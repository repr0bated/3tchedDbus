# Design — Linux desktop integration — V1

**Status:** Draft for owner review. Based on the [approved requirements](requirements.md) at `79ed1d1430`. The contracts below are proposed changes, not claims about installed software, grants or successful pilot calls.

## Decision

Gnoppix renders the desktop and runs the applications. **The container is the identity.** The non-subsidiary human `gnoppix-demo` requests every pilot operation through its existing container on antix1. Neither the Linux account, the installation nor a process on it becomes a 3tched principal. The installation is an execution resource. Malkovich cannot donate authority to the demo.

Deliver browser chat and backend administration first, then native player control. Both work without granting the desktop user root. Accept **managed Linux** only after the independent OS enforcement and denial cases in Requirement 8 pass. The first two demonstrations do not waive that V1 gate. [Browser Desktop](../browser-desktop/design.md) remains separate: no viewer, guest display, capture, input relay or extra VM is needed here.

```mermaid
flowchart LR
    subgraph Linux[Standalone Gnoppix]
        UI[Browser]
        Agent[Optional session agent] --> Player[Player on user bus]
        Guard[Protected executor] --> Unit[Fixed systemd unit]
    end
    subgraph Identity[Identity container]
        Door[Existing TLS door]
        Mount[Mounted 3tchedFS]
        Door --> Mount
    end
    subgraph Host[antix1]
        Bridge[Runtime and tracker]
        State[MutationEngine and private SHM]
        HostSvc[Host runit adapter]
        Bridge --> State
        Bridge --> HostSvc
    end
    UI --> Door
    Agent -->|outbound, app results only| Door
    Guard -->|outbound, protected results only| Door
    Mount <-->|bound D-Bus calls and replies| Bridge
```

Arrows from Linux show who opens the connection. The bridge sends work back over an admitted connection only after tracker `Running`. Neither Linux component accepts inbound network connections or exports a D-Bus proxy. Stopping either one does not break chat.

## 1. Login, discovery and the user interface (R1, R2.3, R3, R5)

Use the existing WireGuard and Decoy login and the committed active, anchored sled binding. The [route generation](../../../crates/op-grpc-bridge/src/browser_route_generation.rs) belongs to that login. `tls.login` identifies the sealed carrier, not the user. The [container door](../../../crates/op-grpc-bridge/src/container_ui_door.rs) terminates TLS. Verify the trusted issuer and expected server name `my.perspective.3tched.com` on every Linux connection. No route inferred from a label, request field, address or TLS name. No new login or copied identity credential.

The first pilot evidence is a real text or canvas response in the standalone browser with no agent installed. Record the redacted route and turn receipts and verify non-subsidiary scope separately. A conflicting subsidiary mark, stale session, ambiguous binding or missing host grant is a setup failure for the affected scenario, not a reason to remap the user. Neither a test label nor a loaded HTML shell is evidence of admission.

Use the [container chat application](../container-chat/requirements.md) selected by [UI staging](../../../deploy/lib/golden/ui-stage.sh). In its SvelteKit/Vite json-render catalog and registry, render the access indicator, authorized choices, confirmation and outcome using projected schemas and private state. The browser never opens a bus or an operation file. The container submits `operations/<plugin>/<method>/call` through its mounted namespace for both UI and chat. Keep `threetched` unchanged. Chat actions require the admitted turn and JEV; direct controls require their own human interaction context. Neither can manufacture the other's provenance.

Use the five labels in R2.3a verbatim. Filter by authority **before** matching names or generating choices. For “start the pilot service” with two permitted matches, ask which one. Do not list hidden alternatives. An explicit, unambiguous reversible app action needs no additional confirmation. An absent, unsupported or denied action produces a visible, scoped explanation even when a model supplies no displayable response.

## 2. One admission decision and one execution location (R5, R7, R8.3)

### Authority and data ownership

Declare methods, errors, side effects, results and capabilities once in Rust `PluginSchema` under `crates/op-plugins/src/state_plugins/`. Register new plugins through the existing registry, derive closed types with `deny_unknown_fields`, regenerate through the normal seal/build process, and require [compiled and pinned declarations](../../../crates/op-grpc-bridge/src/method_contract_admission.rs) to agree. No per-plugin proto, client method list or schema file.

[MethodDecl](../../../crates/op-state-store/src/plugin_schema.rs) has one primary capability. Keep it exact. A method grant permits a kind of action, not an arbitrary destination. Apply the following additional **resource policy** inside the bridge, not as interchangeable capability strings:

| Method family | Primary grant | Additional conditions and sole provider |
|---|---|---|
| `media_player.list`, `status` | Native read | Current inspection consent and session association → local user bus |
| `media_player.pause`, `play`, `raise`, `launch` | Native control | Native read plus control consent, valid reference and live peer support → same user bus |
| `service.inspect`, `run`, `shutdown` on host | Corresponding lifecycle grant | Non-subsidiary host route **and** `cap.service.host.access@v1` for the precise host/service → runit |
| Existing subsidiary lifecycle | Existing subsidiary-permitted grant | Verified subsidiary and its own guest supervisor only; no pilot host inspection |
| `linux_desktop` | Exact grant in R8.10 | Matching installation, executor revision and resource authorization → protected local channel only |
| `browser_desktop` | Existing streamed grants | Existing guest workspace only; no new native route |

[Grant expansion](../../../crates/op-grpc-bridge/src/grant_document.rs) currently yields a set of strings. Add an exact-principal `resource_grants` collection to that **same** validated document, not another grant store. Each entry binds a capability to a typed resource (host binding and service, or installation binding and unit/guard), binding revision and validity interval. Reject duplicates, wildcards, aliases, group-owned resource entries and invalid references. Require both the effective capability and a matching current entry where resource scope applies. Bound the pilot to the approved resources. A bare string, including one inherited from a group, never grants host access. Grant publication and runtime readers must validate the same document. Resolve against one coherent materialized revision; re-read on use and invalidate dependent proposals when it changes. A release manifest does not prove a live grant.

Keep the approved installation binding in the existing identity owner's Cozo store, separate from the identity sled record. One active row per owner: opaque installation reference, protected executor verification key reference, approved unit, policy revision, monotonic binding revision and enabled/revoked state. Replacement is an authorized compare-and-swap that advances the revision and fences old connections and decisions. No self-registration. No other user identity, independent login or local grant database. The approved host service likewise resolves from a trusted host resource record, not from `name` alone.

### Resolution and execution

Create a private immutable `ResolvedAction` containing the verified requester and session, operation ID, origin/turn, pinned method and seal, canonical validated arguments, one scope, resource reference, binding and policy revisions, and applicable route/association generation. Do not add a location selector to method inputs. The following sequence applies to all ingress including nested and delegated requests:

1. In [runtime preflight](../../../crates/op-grpc-bridge/src/runtime.rs), validate the declaration and arguments and resolve authority using committed state. Use [subsidiary admission](../../../crates/op-grpc-bridge/src/runtime_subsidiary.rs) before host eligibility. A missing or inconsistent marked guest binding denies; it never means host. An explicitly host-bound proposal cannot be reinterpreted as a guest call. Resolve one eligible target or stop before confirmation. No provider probe in preflight.
2. For disruptive actions, prepare a private, expiring proposal as described below. Otherwise proceed with the original operation. Reject overlapping native work at entry with `busy` using a nonblocking, generation-bound reservation **before** the runtime execution queue. Release on every completion, refusal and cancellation. Do not queue mutations for reconnect.
3. Pass the original action through `Runtime::call` and `call_owned`. Repeat admission after waiting for execution, compare with the saved action, check approval, and commit `Running` before constructing or using a backend. Recheck live authority and the same resource immediately before provider egress. Never resolve a replacement on mismatch. The [platform dispatcher](../../../crates/op-grpc-bridge/src/runtime_platform.rs) must consume that decision rather than fall through to a different provider.
4. Return only a correlated result. The bridge owns completion, not the agent, socket or supervisor. If delegated under [execution_delegation](../../../crates/op-plugins/src/state_plugins/execution_delegation.rs), intersect the delegate's exact operation and resource permissions with the original requester's authority, link both outcomes and reject a stale binding. An installation executor is a provider, not a delegated identity.

### Human confirmation and policy approval

Use a trusted shell confirmation in the existing container UI, not model text, a generated button with arbitrary arguments, a client boolean or a gateway tool approval. A proposed change ends the originating tool interaction with a pending decision, not a completed mutation. Store the canonical action and impact in requester-private state. Reserve the effect ID separately from the proposal's own operation ID. Do not hold a tracker execution slot or a native association lock while waiting for a human.

Extend the mounted settings pattern used by [Browser Desktop](../../../crates/op-plugins/src/state_plugins/browser_desktop.rs). Return a proposal only from a validated preflight of the actual sealed action. Use a reserved confirmation control in the trusted container shell. It displays the bridge-supplied scope, target, verb, effective arguments, expected impact and expiry. The shell's response carries only the proposal reference, revision and decision over the mounted, human-bound interaction. The door attaches connection provenance that cannot be supplied in JSON. Reject responses without that provenance, including model tools, generated actions and generic calls. Do not treat a chat message saying “yes” as that interaction.

Decline, expiry, logout or revision change invalidates the proposal. Accept atomically once. For chat, resume through an admitted continuation with the original turn linkage and fresh JEV admission; if that linkage cannot be validated, require a fresh request. Never reissue a previous effect to resume chat.

For local privileged changes require a **separate** affirmative policy decision over the same action. If policy requires an independent approver, require that approver's own authorized decision and separation from the requester; absent evidence denies. Bind decisions to the exact operation, resource, executor, revisions, normalized arguments and expiry. Consume the authorization once at final admission. The [task elevation](../../../crates/op-grpc-bridge/src/task_elevation.rs) one-use rule is useful; its host PAM password check is not a Linux installation approval.

## 3. Linux connections through the identity door (R2, R5, R8)

The browser, optional app agent and protected executor use distinct connections within the **same admitted login generation**. A new TCP connection is not a new identity. Use the existing door's TLS upgrade machinery with distinct, versioned app and protected-executor subprotocols. These carry only provider handoffs, never public plugin calls, a generic reverse RPC or viewer frames. Reject browser-originated provider upgrades, protocol/role changes, unexpected compression and unbounded frames. A subprotocol name is not proof of authority.

[Mounted browser admission](../../../crates/op-grpc-bridge/src/runtime_fuse.rs) already pins the original connection to a route lease, container binding and seal. Extend that carrier's private handoff on **both** hosted FUSE and remote `CallerV1` mounts. Bind a short tracked attachment operation to the exact live TLS data descriptor and verified sender, not to the notices descriptor, a standalone operation ID or a caller-supplied session. Verify the mount, current identity, lease, TLS selection and binding fingerprint again on attachment. A remote handle must be connection-owned and single-use. The remote path does not currently supply the hosted desktop guard. Do not rely on `browser_desktop.open` or grant the standalone agent a container mount.

The door relays bounded records on the attached carrier. Register a provider slot only after successful attachment admission. Binding and revocation are sealed lifecycle operations through the same mounted gate; the transport itself cannot initiate Linux work. A private slot keeps role, generation, connection lifetime, cancellation and at most one outstanding operation. App and privileged slots have independent lifetimes. No in-memory copy of authoritative app state. The bridge sends the pinned typed operation with ID, deadline, seal, resource revision and increasing per-connection sequence. Accept one matching response; reject duplicates, oversized records, mismatched role or IDs and expired sequences. Limit records to the smaller of the existing method bounds and negotiated transport limit. Close and invalidate on protocol failure, lost watchers, lease replacement or grant loss. No buffering for a later connection.

The login proves the container, **not** which process on the WireGuard peer opened the connection. Require the OS-backed session proof below **before** reserving an app slot, advertising availability or accepting a player result. For the privileged slot require independent proof of the pre-approved executor key and binding as described in §5. Never accept one role's proof for the other. Neither Linux provider receives an identity credential.

## 4. Native app integration (R2–R4, R6)

### Bind the outbound connection to the actual desktop owner

Split the optional agent package into a graphical user process and a confined connector supervised by the local OS. The connector owns the outbound TLS socket. It runs under a dedicated non-interactive service account, with no player bus, sudo, service-control or policy approval authority. Its protected installation policy pins the permitted local account, trusted agent executable and expected launcher. A different user becoming active on the same machine does not make that user the owner.

Use a private local D-Bus handoff. The connector obtains the sender's unique name and kernel credentials from the bus, pins the process lifetime with a pidfd, and checks its executable, service invocation and login1 session against that policy. Require the consent event from the pinned local session UI for the displayed identity, session and access level. Do not accept a caller-supplied UID, PID, session, bus address or consent flag as proof. Bind subsequent work and replies to that same peer. On owner loss, login1 ambiguity, process exit, lock or user switch, cancel the handoff and close the channel. The connector cannot enable consent itself.

For the app role, the trusted installation must already have an approved **resource** verification key pinned by the bridge and its signing counterpart accessible only to the confined connector. This is a prerequisite for native control, not a new identity, a login credential or a requirement for browser-only access. No key enrollment from an incoming socket. After the local checks, the connector proves possession over a fresh bridge challenge, the app role, a TLS exporter from its own connection, the admitted route generation, opaque session epoch, consent level and revocation revision. The door supplies its independently derived exporter for the exact mounted carrier. The bridge verifies the match and consumes the challenge once. The connector never signs a caller's channel value or exports a reusable proof. Without a trusted binding, matching proof and live local evidence, refuse attachment. This establishes session provenance under a trusted OS, not the integrity of a machine controlled by a hostile root user.

### Consent and session lifetime

Install an opt-in, unprivileged graphical-session agent, off by default. Local consent is an action in the installed session component, not a remotely callable enable method. Show the identity and requested level (inspection or control). Refuse elevated execution. Use the machine's [login1](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html) system service to resolve the agent process to a unique active, unlocked graphical session. Check user, session, seat and process credentials; subscribe to session changes, removal and service owner loss **before** the initial read. Recheck after subscribing and before every action. On uncertain lock evidence, fail closed. A shared UID, environment variable or reachable socket is insufficient.

Expose access state and disablement through sealed identity settings, independent of the ability to issue player commands. Local and backend disablement each advance a durable revocation revision and close their side immediately. Persist only the local revocation floor and pending acknowledgement in private application settings; do not restore an enabled grant from disk. On reconnect exchange revision and disabled state before accepting work. A pending disable wins over an older enable. Acknowledge only after invalidating references and blocking dispatch. While acknowledgement is missing show **revocation pending**. Fresh local consent after reconciliation plus current grants is the sole way back from disabled. A missing record defaults to off.

| Condition | Display and behavior |
|---|---|
| No consent or acknowledged disable | Off; no player reads or effects |
| Lost association, lock, unavailable evidence or conflicting sessions | Unavailable; fence old references, do not pick a replacement |
| Inspection consent and native read | Inspection only unless both control conditions hold |
| Control consent and both native grants | Controllable, subject to each player's capabilities |

Only one native session can own a slot. Refuse a competing attachment without eviction. If ownership itself is ambiguous, block actions until resolved. Session change requires fresh consent. A new connection always gets fresh references and a fresh observation. Closing the agent releases its slot, never the applications or the OS guard.

### Player adapter

Use only the verified graphical user's bus. Resolve an approved player to its unique bus owner and bus credentials, then tie the owner process to the same login1 session. Pin that owner for all reads and effects. Watch name loss, bus loss and process replacement. If a shared user bus cannot establish the exact session, omit that instance. Keep the identity container bus and streamed workspace bus separate.

`media_player.list` returns trusted installed choices and permitted running instances. Use distinct opaque launch and instance references, local to the association generation. Map an instance to a pinned unique owner and owner epoch; map a launch choice to a trusted installed D-Bus activation definition and revision. Never expose executable names, raw bus destinations or arbitrary activation arguments as selectors. A user-writable or session-ambiguous activation mapping is ineligible. Require a supported, session-correct activation path for the pilot fixture.

| Method | Adapter behavior |
|---|---|
| `status` | Read individual `PlaybackStatus`, `CanControl`, `CanPlay`, `CanPause` and `CanRaise` properties only. Re-evaluate the action set. |
| `pause` / `play` | Recheck support and current state. Already in the requested state is an observed no-op. Otherwise send explicit [Pause or Play](https://specifications.freedesktop.org/mpris/latest/Player_Interface.html) to the unique owner and re-read. Never toggle. |
| `raise` | Require `CanRaise` and use [Raise](https://specifications.freedesktop.org/mpris/latest/Media_Player.html). A return alone does not establish focus. Report activation unconfirmed without independent permitted evidence. Never launch as a fallback. |
| `launch` | Only for an explicit open request with a current installed choice. Resolve existing instances first. For an absent player use the approved [D-Bus activation](https://specifications.freedesktop.org/desktop-entry-spec/latest/dbus.html) with no media arguments. Return a new reference only after verifying the expected owner and session. |

Disable implicit activation for ordinary instance calls. No `GetAll`, `Metadata`, screen capture, title, clipboard, path or input collection. Ignore unrelated signal payloads locally. Use owner changes to invalidate; fetch current state on an admitted read, not by polling or retaining a parallel event cache. An installed but inactive player is not a playback target. Distinguish no active instance, unsupported application, unavailable bus and multiple eligible instances.

## 5. Managed Linux enforcement (R8)

### Enforcement belongs to the installation

Use a separately approved, trusted standalone image. Its OS security policy remains in effect from startup whether or not a network connection, guard process or app agent exists. The [streamed guest sudo overlay](../../../deploy/workspace-desktop/stage-agent.sh) is not part of this image. Do not disable an existing administrator's access as an installation side effect of the app agent.

Use a locked-down interactive account baseline for **all** interactive users and applications: deny independent sudo including existing timestamps, `su`, direct SSH/console root login, alternate polkit elevation and privileged group or socket access. Remove inherited privileges and existing privileged sessions before acceptance. Protect sudo/PAM/polkit rules, service definitions, drop-ins, parent directories, binaries, environment files, hooks, executor configuration, authorization material and audit storage from direct or indirect user writes. Restrict setuid/file capabilities, privileged management daemons, package management and system-bus administrative actions so they cannot restore those rights. Any unclassified equivalent privilege blocks managed status. Unsupported terminal or GUI administration is denied, not intercepted and translated into a shell call.

Run the protected executor as a dedicated, non-interactive system service, not as the desktop user. Limit its system-bus policy and polkit authorization to inspection and exact `StartUnit`/`StopUnit` verbs for `gnoppix-local-pilot.service` on [local systemd](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html). Deny other units, transient units, enablement, reload, kill and arbitrary job modes. Use a fixed non-replacing job mode. Require a reviewed noncritical unit with no privileged dependency side effects, automatic restart on intentional stop or forced-kill escalation on stop timeout. Refuse managed operation if provider policy cannot enforce the restriction. No interactive service API, shell or generic privileged helper.

The local guard observes the approved image policy, active sessions, effective privilege sources, unit integrity and supervisor identity. Subscribe to relevant OS changes and invalidate evidence on watcher loss or configuration change. Require a fresh baseline evaluation at startup, after changes and on a privileged request. An unverifiable check, expired evidence, missing guard, bypass or lost channel withdraws privileged availability. A passive root restriction stays in force after loss. Restore managed status only with fresh evidence under approved policy. Management removal, policy changes and replacement require separate governance outside the four pilot methods. Physical boot, rescue access and hardware trust remain outside V1.

### Approval delivery and revocation

Provision the executor verification key and trusted bridge verifier through the separately authorized installation binding, outside login. Keep private material in protected service storage, inaccessible to the agent. These prove provenance of a resource and a decision, not a new user account or general method authority. Use established signing and TLS libraries. Bind a fresh challenge to the live channel, installation, executor and revision and verify both directions. The door relays these proofs but cannot issue decisions. Never accept a key advertised by a connecting client as its own trust anchor.

```mermaid
sequenceDiagram
    participant U as Human shell
    participant B as Bridge and tracker
    participant E as Bound executor
    participant S as Local systemd
    U->>B: Confirm exact proposal once
    B->>B: Verify policy decision and commit Running
    B->>E: Prepare exact action on live channel
    E->>E: Recheck baseline, revision and unit
    E->>B: Ready with fresh one-use challenge
    B->>B: Recheck grants and revision, consume release once
    B->>E: Authenticated release bound to challenge and deadline
    E->>E: Verify and consume before supervisor call
    E->>S: StartUnit or StopUnit on fixed unit
    S-->>E: Job accepted or rejected
    E-->>B: Correlated result
    B-->>U: Receipt outcome, separately authorized observation
```

No effect on prepare. Serialize final release against revocation and replacement at the bridge. Bind release to the entire `ResolvedAction`, policy decision, channel challenge and a short expiry no later than the operation deadline. A lost channel, changed baseline, stale local revision, expired or reused challenge denies execution. Consume locally before sending to systemd; a crash invalidates the channel and all outstanding challenges. No durable executable tickets or offline queue. Treat release sent as the start of **possible** effect: revocation fences pending work, not an undo guarantee for work already released. A lost reply remains uncertain, including after replacement. Never replay it to learn the result.

Implement exactly the four `linux_desktop` contracts in R8.10 with closed `{}` inputs. `get_enforcement_state` can report stale/unavailable evidence with `managed=false` under the current binding. `inspect_service` reads only the bound unit's process state. Each read is separately granted. `start_service` and `stop_service` return acceptance only. Never return process data under mutation authority. No fallback to runit, a guest, or the user agent.

## 6. Host service provider (R7)

Extend [service](../../../crates/op-plugins/src/state_plugins/service.rs) with `inspect({name}) → ServiceStatus` under the independent inspection capability. Validate the existing service-name type and resource scope before the [runit adapter](../../../crates/op-plugins/src/state_plugins/service/methods.rs) calls the internal `Status` member. Check the returned name and project only active state, substate and optional PID/uptime. Return unknown service only for a positively established in-scope absence. `unknown`, a malformed response or a provider diagnostic is not proof of absence. Do not expose raw errors or infer readiness.

The [current runit provider](../../../crates/op-runit-systemctl/src/dbus.rs) can create a persistent runlevel link in `Start`, and `Stop` can accept a missing live service. For this pilot, add non-enabling start and strict orderly-stop behavior **inside that provider**, reached only by the authorized `service.run` and `service.shutdown` paths. Check the approved installed definition and enabled live binding at the provider action boundary. Never call the link-creating path after a separate precheck. No enablement, alternate definition, argument overrides, force or escalation. Preserve unrelated provider callers and existing guest routing. Deny missing provider support rather than silently using the old behavior.

The current lifecycle adapter requires `status` even after acceptance. Separate provider acceptance from observation in its typed result and update the sealed result, [state fold](../../../crates/op-grpc-bridge/src/runtime_platform.rs), guest compatibility and consumers together. Make status optional and omit it without inspection authority **before** disclosure, persistence, subscriptions or receipt recovery. For pilot calls use a distinct authorized inspection after acceptance. A read failure cannot erase an accepted action or turn it into a confirmed start. Use exact `op-desktop-pilot` for positive host mutations, never a production replacement.

## 7. State, evidence and failure handling (R5–R8)

MutationEngine commits authoritative observations to private SHM before notifications. Key observations by verified principal/session, scope, resource, binding revision and applicable association/owner epoch. Merge the changed child only. Commit invalidation on loss through the existing tracked state path; immediately fence display and dispatch on watcher loss even before publication. A stale event, old connection, old grant or replaced executor cannot overwrite a newer observation. Recheck disclosure on subscription, each delivery and recovery. No fallback to a last-known value as live data.

Keep tracker `ReceiptCompleted` and the ledger append one action. Link the operation, permitted resource, scope, decision class and delegated proof where relevant. Do not log raw private arguments, approvals, credentials, bus messages or media details. Personal mode excludes both ledger and vectorization. The mounted [`_3tched_fs.get_receipt`](../../../crates/op-plugins/src/state_plugins/_3tched_fs.rs) recovers caller/session-bound proof, not domain results. Read current state separately under current grants. No new receipt store.

| Evidence | User-visible outcome |
|---|---|
| Invalid input, policy denial, expired proposal, ambiguity or offline before send | Explain the permitted reason; no effect, no fabricated completion receipt |
| Read timeout or missing observation | Unavailable or stale, not current |
| Explicit refusal or conclusive failure | Distinguish local refusal, bridge denial, rejected approval and provider failure |
| Mutation possibly sent, no matching conclusive receipt by deadline | `outcome_unknown` with the original permitted operation reference; never retry automatically |
| Receipt confirms acceptance only | Accepted; state unconfirmed unless a current authorized observation agrees |
| Successful receipt plus matching fresh evidence | Confirm the requested result for that resource only. Otherwise report the permitted actual state without attributing it to the request |

Bound all waits by the original deadline, including transport and provider work. Keep cancellation independent from a blocked read. A duplicate operation ID resolves through the original tracker record, never another effect. On reconnection refresh authorization and availability first, then recover eligible proof and read current state. A changed state alone does not resolve an uncertain operation.

## 8. Acceptance and release boundaries

Use the [acceptance scenarios](requirements.md#acceptance-scenarios) as the test matrix. The following evidence complements, not replaces, those scenarios. No tests, installations or permissions are authorized by this design.

| Boundary | Evidence required on request |
|---|---|
| Rust contract and admission | Closed inputs and result validation; independent grant combinations; stale schema, mismatched resource, wrong caller, cancelled confirmation, concurrent duplicate and revocation races; tracker ordering and Personal-mode exclusions |
| Container and actual Gnoppix browser | Real chat turn without the agent; identical scope, confirmation, refusal and receipt semantics in chat and rendered controls; host start cannot enable a disabled definition; subsidiary collision tested outside the demo |
| Same WireGuard peer, wrong process | Try a different local user before the owner connects and while the owner is attached. Repeat with an unapproved same-UID process and a proof replayed on another TLS connection. None can reserve or displace the slot, submit consent, publish a result or learn the owner's applications. The authorized owner can still attach after the rejected first attempt. |
| Native XFCE | Real player launch and manual playback change, multiple owners, owner replacement, shared bus ambiguity, local disable while disconnected, lock and user switch, busy and lost replies. Check permitted fields only and ordinary input with the network disconnected |
| Managed standalone image | Separate read grants; effective denial paths for every interactive account, restart and offline behavior, guard tampering, direct executor calls, replaced binding, lost acknowledgement, one authorized start and orderly stop without force |
| Resource bounds | Observe single-flight refusal and bounded memory under a stalled peer, cancellation on lease loss, no queued effects, no persistent execution slot during idle connections or human confirmation |

Package the optional session agent independently from the protected OS policy and executor. Removing the former revokes native access without changing administration or the latter. An incompatible door, client, catalog or provider disables only the affected integration; rollback never restores old authority or replays work. Use the existing dev release process for authorized antix1 changes. The standalone image and its installation require separate approval. Neither a host build nor a release alone proves the remote application or managed policy is present.
