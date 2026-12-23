# Design — Linux desktop integration — V1

**Status:** Owner approved the design on 2026-12-22 at `3b131c9d15`, including the connector and in-place installation clarifications to the [requirements](requirements.md) originally approved at `79ed1d1430`. See the [implementation plan](tasks.md). Approval does not establish installed software, grants or successful pilot calls.

## Overview and architecture

Gnoppix renders the desktop and runs the applications. **The container is the identity.** The non-subsidiary human `gnoppix-demo` requests every pilot operation through its existing container on antix1. Neither the Linux account, the installation nor a process on it becomes a 3tched principal. The installation is an execution resource. Malkovich cannot donate authority to the demo.

Deliver browser chat and backend administration first, then native player control. Both work without granting the desktop user root. Accept **managed Linux** only after the independent OS enforcement and denial cases in Requirement 8 pass. The first two demonstrations do not waive that V1 gate. [Browser Desktop](../browser-desktop/design.md) remains separate: no viewer, guest display, capture, input relay or extra VM is needed here.

```mermaid
flowchart LR
    subgraph Linux[Standalone Gnoppix]
        UI[Browser]
        Agent[Optional session agent] --> Player[Player on user bus]
        Agent <-->|private local D-Bus| Connector[Confined app connector]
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
    Connector -->|outbound, app channel| Door
    Guard -->|outbound, protected results only| Door
    Mount <-->|bound D-Bus calls and replies| Bridge
```

Arrows to the door show who opens each connection. The bridge sends work back over an admitted connection only after tracker `Running`. The agent, connector and executor expose no network listener or generic D-Bus proxy. Chat works without all three.

### Requirements traceability

| Approved requirement | Design sections | Decisive evidence in §9 |
|---|---|---|
| 1. Existing identity | §§1, 3 | Real chat turn without a native provider |
| 2. Current desktop only | §§3–4, 8 | Wrong-user rejection, disable across restart, no grant crossover |
| 3. Discovery | §§1–2, 4, 8 | Filtered choices, separate launch and instance references |
| 4. Local actions | §§2, 4, 8 | Visible launch, manual resume, explicit pause, no duplicate |
| 5. Execution boundary | §§2–3, 7–8 | Pinned scope, tracker order and correlated receipt |
| 6. Recovery and privacy | §§3–4, 7–8 | Broken connection, lost reply, stale peer and metadata exclusion |
| 7. Backend administration | §§1–2, 6–8 | Host grant intersection, trusted confirmation and independent inspection |
| 8. Managed Linux | §§2–3, 5, 7–8 | Current guard evidence, local denials and a single authorized effect |

### Components and build ownership

Proposed source homes in this repository, not existing installations:

| Owner | Artifact and responsibility |
|---|---|
| Separate pinned `3tched.com` repository, `src/container-chat/` | Confirmation UI tasks: trusted shell, Svelte registry, catalog, private proposal subscription and decision handler. The sealed method and door admission stay in `3tchedDbus`. |
| `crates/op-linux-desktop/src/bin/op-desktop-agent.rs` | XFCE session process: local consent, session ownership, MPRIS and activation |
| `crates/op-linux-desktop/src/bin/op-desktop-connector.rs` | Confined app transport, local peer checks, session proof and durable disablement |
| `crates/op-linux-desktop/src/bin/op-linux-executor.rs` | Independent system service: OS guard, protected channel and fixed-unit operations; no session agent dependency |
| `deploy/linux-desktop/` | Debian package definitions, systemd units, XFCE session startup, D-Bus policy, activation allowlist and managed baseline under `managed/` |
| `crates/op-plugins/src/state_plugins/`, `crates/op-grpc-bridge/`, `crates/_3tched-fs/` | Sealed declarations, policy and execution, mounted handoffs and private publications, respectively |

Add `op-linux-desktop` as a Rust 2024 workspace member. Build from the repository root in an isolated build environment matching the approved Gnoppix amd64 glibc baseline: `cargo build --locked --release --target x86_64-unknown-linux-gnu -p op-linux-desktop --bins`. Reuse the declaring Rust types or their generated bindings; no client copy of plugin schemas. Keep the three binaries out of the host release inventory. Package the agent and connector together in `op-desktop-agent` and the executor and managed policy separately in `op-linux-executor`, as versioned amd64 `.deb` packages with signed repository metadata. Record source commit, target, package digests and supported seal versions. The pilot administrator installs only approved versions from the authenticated package source. No private keys in packages. Keep service secrets under `/etc/op-dbus/secrets/` and non-secret settings under `/etc/op-dbus/env/`, one per file. Neither package enrolls an identity. Installing the agent alone grants no control; installing the executor alone cannot confer managed status.

## 1. Login, discovery and the user interface (R1, R2.3, R3, R5)

Use the existing WireGuard and Decoy login and the committed active, anchored sled binding. The [route generation](../../../crates/op-grpc-bridge/src/browser_route_generation.rs) belongs to that login. `tls.login` identifies the sealed carrier, not the user. The [container door](../../../crates/op-grpc-bridge/src/container_ui_door.rs) terminates TLS. Verify the trusted issuer and expected server name `my.perspective.3tched.com` on every Linux connection. No route inferred from a label, request field, address or TLS name. No new login or copied identity credential.

**Door trust.** The [renewal service](../../../deploy/runit/perspective-cert-renew/run) uses Let's Encrypt for `*.perspective.3tched.com`. The native connector and executor use rustls WebPKI verification with the root-owned `/etc/ssl/certs/ca-certificates.crt` supplied and updated by Gnoppix's authenticated `ca-certificates` package, matching the [projector's validation model](../../../crates/op-grpc-bridge/src/bin/op-perspective-tls-projector.rs). The trust anchors are the approved distribution roots, not an issuer string, a pinned leaf, the bridge's internal door CA or a certificate downloaded from the peer. Use SNI and verify the SAN for the exact expected name, chain, usage and validity at current time. No user-supplied CA override or insecure retry. Missing roots, untrusted time or chain failure block attachment. Normal valid leaf renewal needs no client reprovisioning. The browser uses its normal HTTPS verifier. TLS trust is distinct from the role-specific resource proofs below.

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

[Grant expansion](../../../crates/op-grpc-bridge/src/grant_document.rs) currently yields a set of strings. Extend the same grant document with the exact-principal `resource_grants` in §8. For the host, require the effective method capability, effective `cap.service.host.access@v1` and a matching resource entry for that host capability. For the protected provider require the effective method capability and a matching entry for that same capability. Neither group inheritance nor a resource entry alone suffices. Read both checks from the same materialized document at preflight and again at execution. A release manifest does not prove a live grant.

Keep the approved installation binding in the existing identity owner's Cozo store, separate from the identity sled record. One active installation per owner; independently revisioned role bindings for the optional connector and protected executor. Each binds an opaque installation ID, role, verification key reference, policy revision, monotonic binding revision and enabled/revoked state. Only the executor binding names the approved unit. Replacing a role is an authorized compare-and-swap that fences its old connections and decisions. Removing the connector cannot change enforcement. Replacing the installation invalidates both roles. No self-registration, additional user identity, independent login or local grant database. The approved host service likewise resolves from a trusted host resource record, not from `name` alone.

### Resolution and execution

Create a private immutable `ResolvedAction` containing the verified requester and session, operation ID, origin/turn, pinned method and seal, canonical validated arguments, one scope, resource reference, binding and policy revisions, and applicable route/association generation. Do not add a location selector to method inputs. The following sequence applies to all ingress including nested and delegated requests:

1. In [runtime preflight](../../../crates/op-grpc-bridge/src/runtime.rs), validate the declaration and arguments and resolve authority using committed state. Use [subsidiary admission](../../../crates/op-grpc-bridge/src/runtime_subsidiary.rs) before host eligibility. A missing or inconsistent marked guest binding denies; it never means host. An explicitly host-bound proposal cannot be reinterpreted as a guest call. Resolve one eligible target or stop before confirmation. No provider probe in preflight.
2. For disruptive actions, prepare a private, expiring proposal as described below. Otherwise proceed with the original operation. Reject overlapping native work at entry with `busy` using a nonblocking, generation-bound reservation **before** the runtime execution queue. Release on every completion, refusal and cancellation. Do not queue mutations for reconnect.
3. Pass the original action through `Runtime::call` and `call_owned`. Repeat admission after waiting for execution, compare with the saved action, check approval, and commit `Running` before constructing or using a backend. Recheck live authority and the same resource immediately before provider egress. Never resolve a replacement on mismatch. The [platform dispatcher](../../../crates/op-grpc-bridge/src/runtime_platform.rs) must consume that decision rather than fall through to a different provider.
4. Return only a correlated result. The bridge owns completion, not the agent, socket or supervisor. If delegated under [execution_delegation](../../../crates/op-plugins/src/state_plugins/execution_delegation.rs), intersect the delegate's exact operation and resource permissions with the original requester's authority, link both outcomes and reject a stale binding. An installation executor is a provider, not a delegated identity.

### Human confirmation and policy approval

Use a trusted shell confirmation in the existing container UI, not model text, a generated button with arbitrary arguments, a client boolean or a gateway tool approval. A proposed change ends the originating tool interaction with a pending decision, not a completed mutation. Store the canonical action and impact in requester-private state. Reserve the effect ID separately from the proposal's own operation ID. Do not hold a tracker execution slot or a native association lock while waiting for a human.

**Control owner.** The pinned `3tched.com` repository owns the container chat shell (`src/container-chat/`), its Svelte registry, catalog and confirmation handler. [UI staging](../../../deploy/lib/golden/ui-stage.sh) builds that app, not `vendor/kiroween-ui`. Reserve the confirmation component for the trusted shell spec. Generated specs cannot instantiate it, dispatch its action or supply its display data. The shell shows the bridge-supplied scope, target, verb, effective arguments, expected impact and expiry. Only an explicit user gesture invokes the handler. A text “yes”, a tool result or a generated UI event cannot confirm.

**Delivery.** Both a chat tool under an admitted turn and a rendered action use the same validated proposal path. Commit the proposal through Runtime, which ledgers it like any committed state, to a dedicated requester/session-private `ui_proposals` field of the `gemma_brain` root, separate from editable UI specs (owner decision 2026-12-22: Runtime is the one writer; the `MutationEngine` struct is no longer constructed outside tests). Link chat proposals to the originating conversation and turn. Return a pending reference to chat, not a decision token. Extend the [mounted publication selector](../../../crates/_3tched-fs/src/publication.rs) with an exclusive `SubscribeConfirmations` selection and the [private reader](../../../crates/op-grpc-bridge/src/runtime_publication.rs) with its own owner check, not the streamed desktop's workspace binding. The shell requests this dedicated selection via the existing mounted `Subscribe` transport. Never include it in general catalog, model, public or mixed streams. On wake or initial hydration read current private SHM under fresh authority; discard superseded revisions. A missing shell, dropped subscription or expired proposal cannot auto-accept.

**Return path.** Add a sealed human-only `gemma_brain.decide_ui_proposal` in the [workspace contract](../../../crates/op-plugins/src/state_plugins/ui_workspace_contract.rs), separate from generic `handle_ui_event`. Require `cap.ui.proposal.decide@v1` for the decision and the same exact owner for the private selection. This capability never grants the underlying action. Input is only `{proposal_id: UUID, revision: u64, decision: accept | decline}`. Return the decision disposition, never an effect receipt. A trusted shell decision invokes the existing mounted call file; ordinary invocation without the bound interaction is forbidden.

Only the mounted accept branch of [tls_door](../../../crates/op-grpc-bridge/src/tls_door.rs) constructs `MountedBrowser`. Extend [UiService](../../../crates/op-grpc-bridge/src/container_ui_door.rs) to require that live request extension, the expected same-origin UI request and an active private subscription. At delivery bind the proposal revision to the actual carrier, mount, authenticated sender, login generation and session. On decision pair the open call descriptor with that carrier as in `bind_desktop`, with an equivalent sender-bound, single-use `CallerV1` rendezvous on remote mounts. The bridge validates the live pair against the delivery binding and the **call-file-allocated** operation ID. No header, client ID or JSON property establishes provenance. A replaced connection requires fresh authorized delivery and a new gesture; invalidate the previous pairing. Exclude the decision from model tools. Deny missing or stale pairs on every ingress. The binding proves channel provenance, not human presence by itself: V1 trusts the pinned shell and an uncompromised browser, not arbitrary scripts running in that origin.

Decline, expiry, logout or revision change invalidates the proposal. Accept atomically once. For chat, resume through an admitted continuation with the original turn linkage and fresh JEV admission; if that linkage cannot be validated, require a fresh request. Never reissue a previous effect to resume chat.

For local privileged changes require a **separate** affirmative policy decision over the same action. If policy requires an independent approver, require that approver's own authorized decision and separation from the requester; absent evidence denies. Bind decisions to the exact operation, resource, executor, revisions, normalized arguments and expiry. Consume the authorization once at final admission. The [task elevation](../../../crates/op-grpc-bridge/src/task_elevation.rs) one-use rule is useful; its host PAM password check is not a Linux installation approval.

## 3. Linux connections through the identity door (R2, R5, R8)

The browser, optional app connector and protected executor open distinct connections within the **same admitted login generation**. A new TCP connection is not a new identity. Use the existing door's TLS upgrade machinery with distinct, versioned app and protected-executor subprotocols. These carry only provider handoffs, never public plugin calls, a generic reverse RPC or viewer frames. Reject browser-originated provider upgrades, protocol/role changes, unexpected compression and unbounded frames. A subprotocol name is not proof of authority.

The executor starts with the OS to enforce local restrictions. Before verified login it has no execution channel. Login expiry, logout or generation replacement closes both provider slots, drops pending challenges and prevents new work. Closing one tab need not end a still-valid login. After a new login require fresh attachment, reconciliation and authorization. No queued operation crosses that boundary.

### Wire contract

Use RFC 6455 over the existing TLS door with exactly one negotiated subprotocol, `3tched.app.v1` or `3tched.executor.v1`. One unfragmented binary message carries one UTF-8 JSON object; no text messages, compression, concatenated objects or arbitrary method names. Reject malformed UTF-8, duplicate or unknown fields, excessive nesting (more than 16 levels), invalid order and role mismatch before handling payloads. Normal ping, pong and close frames carry no application data.

| Limit including envelope | App | Executor |
|---|---:|---:|
| Maximum complete message | 64 KiB | 16 KiB |
| Maximum handshake, revocation or cancellation record | 4 KiB | 4 KiB |
| In-flight operations per channel | 1 | 1 |

Set frame and message limits before reading the body, also respecting smaller carrier/method bounds. One bounded read and write buffer per direction; no unbounded output queue. Close on overflow. Allow 5 seconds for upgrade and 5 seconds for proof. Cap each exchange by the earlier of the originating deadline and 30 seconds; timeout after possible dispatch follows §7. Never extend a deadline on reconnect.

Use closed records `{kind, seq, body}` with `seq` a strictly consecutive `u64` per direction starting at 1. Bind role, version and connection epoch at handshake. First exchange `challenge → proof → attached` or close. Only reconciliation is permitted before consent is current. App records: `revoke`, `ack`, `request`, `result`, `cancel`. Executor records: `inspect`, `prepare`, `ready`, `release`, `result`, `cancel`. An operation body carries `operation_id` (canonical UUID), `binding_revision` (u64), `deadline_ms` (UTC Unix milliseconds), seal hash and the role-specific typed payload. A result echoes the correlation fields; a consumed sequence or retired epoch cannot be reused. The protocol is a carrier for sealed types, not a second schema registry.

**Signed bytes.** For both subprotocols the bridge, connector and executor sign and verify the UTF-8 bytes of the [RFC 8785 JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785#section-3) array `[subprotocol, sender, connection_epoch, kind, seq, body]`. Use the exact negotiated subprotocol, `sender` equal to `bridge`, `connector` or `executor` as determined by channel direction and role, and the epoch from the live challenge. Include the complete validated body with all applicable bindings from §§4–5, excluding only its own `body.signature`. Preserve nested signatures. Check channel bindings against independently established values; never accept them solely from the record.

On this provider wire only, encode 64-bit integers (including `seq`, generations, revisions and deadlines) as canonical decimal strings to avoid rounding. Reject leading zeros except `"0"`, `+`, `-0`, fractions, exponents and out-of-range values. Encode opaque byte strings, including challenges, TLS exporters and signatures, as unpadded base64url. Reject noncanonical forms before verification. Do not sign WebSocket framing or change the sealed plugin types.

[Mounted browser admission](../../../crates/op-grpc-bridge/src/runtime_fuse.rs) already pins the original connection to a route lease, container binding and seal. Extend that carrier's private handoff on **both** hosted FUSE and remote `CallerV1` mounts. Bind a short tracked attachment operation to the exact live TLS data descriptor and verified sender, not to the notices descriptor, a standalone operation ID or a caller-supplied session. Verify the mount, current identity, lease, TLS selection and binding fingerprint again on attachment. A remote handle must be connection-owned and single-use. The remote path does not currently supply the hosted desktop guard. Do not rely on `browser_desktop.open` or grant the standalone agent a container mount.

The door relays bounded records on the attached carrier. Register a provider slot only after successful attachment admission. Binding and revocation are sealed lifecycle operations through the same mounted gate; the transport itself cannot initiate Linux work. A private slot keeps role, generation, connection lifetime, cancellation and at most one outstanding operation. App and privileged slots have independent lifetimes. No in-memory copy of authoritative app state. The bridge sends the pinned typed operation with ID, deadline, seal, resource revision and increasing per-connection sequence. Accept one matching response; reject duplicates, oversized records, mismatched role or IDs and expired sequences. Limit records to the smaller of the existing method bounds and negotiated transport limit. Close and invalidate on protocol failure, lost watchers, lease replacement or grant loss. No buffering for a later connection.

The login proves the container, **not** which process on the WireGuard peer opened the connection. Require the OS-backed session proof below **before** reserving an app slot, advertising availability or accepting a player result. For the privileged slot require independent proof of the pre-approved executor key and binding as described in §5. Never accept one role's proof for the other. Neither Linux provider receives an identity credential.

### The desktop's mount of its identity

The container stays the identity (owner decisions 2026-12-23). The Linux installation gets no catalog, state, store, grants or bridge of its own, and never the host's mounts. It mounts the identity container's **own** namespaces at `/run/mounts/3tchedFS` and `/run/mounts/threetched` with the same `3tched-fs` binary and a remote call route, so a local change on the desktop goes to antix1, runs as that container through `Runtime::call` and lands on the Snowball ledger. Antix1 remains the only source of truth.

- **Transport.** gRPC over HTTP/2 on an outbound TLS connection to the identity's door, with the connector's WebPKI verification and exact door name, over the installation's WARP path to the mesh. No listener, no bus forwarding (R2.9). Only typed requests cross: publication open, wait and read, `AuthorizeMethod`, `CallWithOperationId` and `ReadProgress`. Duplex streams and confirmation binding are refused; human decisions stay in the browser.
- **Identity, once per connection.** The mount attaches as a third provider role, `mount`, on the existing attachment path: the bridge's challenge, a proof bound to that connection's TLS exporter and signed with the identity's perspective key, verified by the bridge against the identity's binding, with the attachment's receipt on the ledger. Every later request on that connection inherits the attached identity. A new connection proves again. Logout, expiry or a replaced login generation ends the mount's attachment like the other providers'.
- **Execution.** The door, inside the identity container, serves the requests of an attached mount connection on its own plugins-bus connection bound with `BindCurrentContainer`, so each call runs under the container's current grants. The door adds no authority and keeps no mount state beyond the attachment.
- **Locality (R4.4).** Desktop applications never read the mount. Only 3tched reads and calls wait on the network; an unreachable door fails those with `EIO` or `ENOTCONN` and leaves the desktop working.

## 4. Native app integration (R2–R4, R6)

### Bind the outbound connection to the actual desktop owner

Split the optional agent package into a graphical user process and a confined connector supervised by the local OS. The connector owns the outbound TLS socket. It runs under a dedicated non-interactive service account, with no player bus, sudo, service-control or policy approval authority. Its protected installation policy pins the permitted local account, trusted agent executable and expected launcher. A different user becoming active on the same machine does not make that user the owner.

Use a private local D-Bus handoff. The connector obtains the sender's unique name and kernel credentials from the bus, pins the process lifetime with a pidfd, and checks its executable, service invocation and login1 session against that policy. Require the consent event from the pinned local session UI for the displayed identity, session and access level. Do not accept a caller-supplied UID, PID, session, bus address or consent flag as proof. Bind subsequent work and replies to that same peer. On owner loss, login1 ambiguity, process exit, lock or user switch, cancel the handoff and close the channel. The connector cannot enable consent itself.

For the app role, the connector signs with the identity container's own perspective key (`perspective.key`, derived from its WireGuard secret by [perspective.rs](../../../crates/op-identity/src/perspective.rs)), which on the installation only the confined connector can read. The role binding pins it as `perspective:<key>`, and the bridge verifies it against the identity volume's Decoy-signed binding. The bridge signs its own records with the control plane's perspective key, which the connector pins from a root-owned setting. Every record in both directions is signed over `PKP1 || u32le(len) || signing input`, apart from `PKS1` seals and `PKB1` bindings, and a record that does not verify is never used. This is a prerequisite for native control, not a new identity.

The connector proof establishes the provenance of the checks, not that a player or the user's own applications tell the truth. Treat results as observations from that session, never authority for a protected action. Missing trusted launch evidence or an unprovable session prevents app attachment even on a single-user machine. For offline disablement, the pinned connector may prove its role and channel with consent level `off` solely to exchange revocation floors and acknowledgements. This cannot reserve a player slot, read apps or enable access. Close after reconciliation; require fresh proof for an active session.

### Consent and session lifetime

Install an opt-in, unprivileged graphical-session agent, off by default. Local consent is an action in the installed session component, not a remotely callable enable method. Show the identity and requested level (inspection or control). Refuse elevated execution. Use the machine's [login1](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html) system service to resolve the agent process to a unique active, unlocked graphical session. Check user, session, seat and process credentials; subscribe to session changes, removal and service owner loss **before** the initial read. Recheck after subscribing and before every action. On uncertain lock evidence, fail closed. A shared UID, environment variable or reachable socket is insufficient.

Expose access state and disablement through sealed identity settings, independent of player authority. Either side can immediately fence dispatch and invalidate references, including during an outstanding call. Use the connector-owned revocation record and reconciliation protocol in §8. Keep only the control exchange open to propagate disablement and acknowledge it; close the app attachment. If offline, show **revocation pending** until acknowledged. A reconciled disable never enables access. Re-enabling requires a new local consent event for the current session and revision plus fresh backend admission. No local or backend restart restores consent.

| Condition | Display and behavior |
|---|---|
| No consent or acknowledged disable | Off; no player reads or effects |
| Lost association, lock, unavailable evidence or conflicting sessions | Unavailable; fence old references, do not pick a replacement |
| Inspection consent and native read | Inspection only unless both control conditions hold |
| Control consent and both native grants | Controllable, subject to each player's capabilities |

Only one native session can own a slot. Refuse a competing attachment without eviction. If ownership itself is ambiguous, block actions until resolved. Session change requires fresh consent. A new connection always gets fresh references and a fresh observation. Closing the agent releases its slot, never the applications or the OS guard.

### Player adapter

Use **Rhythmbox** as the launch fixture. Upstream declares the [session activation service](https://github.com/GNOME/rhythmbox/blob/2a5eb8b2f74248cdec762b68ccb7693fe4464d5d/data/org.gnome.Rhythmbox3.service.in) `org.gnome.Rhythmbox3` separately from the [MPRIS owner](https://github.com/GNOME/rhythmbox/blob/2a5eb8b2f74248cdec762b68ccb7693fe4464d5d/plugins/mpris/rb-mpris-plugin.c#L1524-L1525) `org.mpris.MediaPlayer2.rhythmbox`. Require a package-owned, unshadowed service definition on a session-correct bus, an enabled MPRIS plugin and a verified mapping of both owners to the intended player process. For `launch`, request `org.freedesktop.DBus.StartServiceByName` for the fixed activation name with flags zero, not an executable or a desktop file's `Exec` text. A bus that may launch outside the selected session is ineligible. Require visible startup in the pilot; absent activation support blocks launch acceptance rather than selecting another program. Use a second approved running MPRIS player for ambiguity, not a second copy of this single-instance service. Typed contracts are in §8.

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

**Pilot source: harden the existing standalone `gnoppix-dev` installation in place.** No new ISO, guest seed, image factory or copy of the identity container. The pilot administrator owns the maintenance window and approves the exact baseline and recovery procedure separately. The [streamed guest sudo overlay](../../../deploy/workspace-desktop/stage-agent.sh) is never applied. Do not remove administrator access as a side effect of installing the app agent.

1. Record OS/package provenance, architecture and installed policy, including all interactive accounts and privileged entry points. Confirm the trusted starting system, isolated noncritical unit and an independently controlled recovery path before changing access. If provenance or recovery is inadequate, stop with the installation unmanaged.
2. Stage the signed executor package and reviewed `deploy/linux-desktop/managed/` policy, approved resource binding and protected service keys. Prepare a rollback of the affected configuration under the maintenance authority. Do not grant the desktop user recovery or executor credentials.
3. Apply the baseline below in a separate authorized maintenance transaction. Terminate old elevated sessions and remove cached elevation. Restart into the policy with ordinary apps available and privileged dispatch disabled. The operator must not rely on the disabled route to finish setup.
4. Require current guard evidence before permitting the separately authorized pilot calls on the fixed unit. Keep all other privileged dispatch closed. Accept the installation as managed only after the positive and denial cases pass. On failure withdraw pilot dispatch. Only a separate authorized recovery action may restore the earlier configuration; that machine remains unmanaged.

Use a locked-down interactive account baseline for **all** interactive users and applications: deny independent sudo including existing timestamps, `su`, direct SSH/console root login, alternate polkit elevation and privileged group or socket access. Remove inherited privileges and existing privileged sessions before acceptance. Protect sudo/PAM/polkit rules, service definitions, drop-ins, parent directories, binaries, environment files, hooks, executor configuration, authorization material and audit storage from direct or indirect user writes. Restrict setuid/file capabilities, privileged management daemons, package management and system-bus administrative actions so they cannot restore those rights. Any unclassified equivalent privilege blocks managed status. Unsupported terminal or GUI administration is denied, not intercepted and translated into a shell call.

Run the protected executor as a dedicated, non-interactive system service, not as the desktop user. Limit its system-bus policy and polkit authorization to inspection and exact `StartUnit`/`StopUnit` verbs for `gnoppix-local-pilot.service` on [local systemd](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html). Deny other units, transient units, enablement, reload, kill and arbitrary job modes. Use a fixed non-replacing job mode. Require a reviewed noncritical unit with no privileged dependency side effects, automatic restart on intentional stop or forced-kill escalation on stop timeout. Refuse managed operation if provider policy cannot enforce the restriction. No interactive service API, shell or generic privileged helper.

### Enforcement evidence

The executor's guard evaluates a signed, versioned baseline from the approved managed package, pinned to the installation binding by the bridge. The baseline identifies approved package versions, hashes, owners, modes, ACLs, privileged executables and capabilities, allowed service dependencies, policy files and the permitted interactive account set. Reject unexpected entries and writable resolution paths. Never derive the expected baseline from the running machine being assessed.

| Evidence | Local source and failure rule |
|---|---|
| Effective privilege paths | Compare effective account/group membership and running process credentials with the baseline, including inherited groups, capabilities, setuid executables and control socket ACLs. Require the approved complete PAM, sudo, SSH, D-Bus and polkit configuration including includes and overrides. Unknown extensions or unreadable inputs fail closed. |
| Sessions and supervisor | Pin system-bus owners and kernel credentials for login1 and systemd. Compare login1 session inventory and process ownership with the allowed sessions. Refuse independent privileged logins or loss of the owner watches. |
| Fixed service | Resolve the exact unit with systemd. Check loaded identity, fragment and drop-in paths, effective commands, environment inputs, dependencies, stop behavior and pending reload state. Verify protected files and ancestor permissions against the signed baseline; disallow aliases or user-controlled substitutions. |

These observations belong to the protected local OS service, not a remote plugin reading Linux files or invoking shell commands. Grant narrowly scoped read access for inspection; if the host cannot supply sufficient evidence under that policy, report unmanaged. Arm filesystem, process and D-Bus change watches before evaluation. Discard a scan raced by a change. Overflow, missed events, owner replacement or reboot invalidate the current generation. Re-evaluate at boot, after invalidation and immediately before release. Bind the signed report to the live challenge, boot epoch, baseline digest, binding revision, observation generation and pass/fail classes. The bridge accepts it for at most 30 seconds and never beyond the channel or policy lifetime. A new mutation requires a fresh check regardless of that display lifetime. Do not transmit raw account or file inventories.

A missing guard, failed check, expired evidence, bypass or lost channel withdraws privileged availability. OS restrictions remain active offline. Require fresh evidence to restore managed status. Management removal, policy changes and replacement need separate governance outside the four pilot methods. This checks a trusted running installation, not hardware attestation or resistance to an already compromised kernel.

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

Treat the optional `ServiceOperationOutput.status` migration as **one atomic compatibility change**: declaration, seal, host and guest serializers, state folds, disclosure filters, generated bindings and every UI/chat consumer move together. No independently shippable change may omit status while an old consumer still requires it. Reject incompatible seals rather than constructing an empty status.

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

## 8. Data models

These are design constraints for the owning Rust declarations and policy validation. The implementation derives wire schemas and clients from those owners. Unless marked optional, fields are required; new record types reject extra fields. UUIDs use canonical lowercase hyphenated notation. Revisions never wrap.

### Resource grants (R5.5–5.7, R7.1, R8.3)

Extend the exact principal entry in [grant_document.rs](../../../crates/op-grpc-bridge/src/grant_document.rs) with optional `resource_grants: ResourceGrant[]` (absent means empty). No new top-level key. Preserve existing `capabilities`, `groups`, aliases and chatbot ownership checks. Only a canonical principal UUID entry may own this field; reject it even if empty on every `GRANT_GROUPS` entry, including `$ROOT` and `$SUBSIDIARY`. Retain the closed group set, existing-reference checks and prohibition on nested groups. Membership never changes subsidiary routing.

| `ResourceGrant` field | Type and constraint |
|---|---|
| `capability` | Exact string allowed for the resource kind below |
| `resource` | One closed tagged object below; no hostname, free-form URI or display alias |
| `binding_revision` | Positive `u64`, equal to the current approved binding revision at use |
| `not_before`, `expires_at` | Nonnegative `i64` UTC Unix seconds; `not_before < expires_at`, start inclusive, end exclusive |

| `resource.kind` | Other fields | Allowed `capability` |
|---|---|---|
| `host_service` | `host_id: UUID`, `service: string` validated by [ServiceName](../../../crates/op-plugins/src/service_def.rs) | `cap.service.host.access@v1` |
| `installation_guard` | `installation_id: UUID` | `cap.linux.desktop.governance.read@v1` |
| `installation_unit` | `installation_id: UUID`, `unit: \"gnoppix-local-pilot.service\"` | One of `cap.linux.desktop.service.inspect@v1`, `cap.linux.desktop.service.start@v1`, `cap.linux.desktop.service.stop@v1` |

The trusted provisioning record assigns an opaque resource UUID, not a second principal. Resolve the host ID to the approved antix1 binding; only `op-desktop-pilot` is eligible for pilot mutations. Require a separate entry per action where applicable. Reject duplicate `(capability, resource)` pairs, unknown tags, invalid intervals, mismatched capability kinds and wildcards during whole-document validation. At admission join the exact principal, current binding, revision, effective capabilities and current time. Unresolved, revoked, expired or untrusted evidence denies that request; a syntactically valid expired row does not invalidate unrelated principals.

Extend the shared validator used by [op-grants-materializer](../../../crates/op-grpc-bridge/src/bin/op-grants-materializer.rs) and every reader. Preserve the existing publication mechanism: validate `/etc/opdbus/capability-grants.json`, atomically publish the same bytes at `/dev/shm/opdbus/capability-grants.json` with mode `0600`, then mark readiness. Invalid or unreadable source removes readiness and projects `{}`. Missing readiness or failed publication is a denial, not permission to reuse prior bytes. Read the current projection once per decision and compare the admitted document generation and resource revision again before dispatch. Watch replacement and fence pending decisions on change or watch loss. `generate` may expand `$ROOT.capabilities` only; it must preserve and never synthesize resource entries. Upgrade validators and consumers before publishing scoped grants.

### Local revocation (R2.4–2.7)

The confined connector is sole writer of `/var/lib/op-desktop-connector/revocation.json` on standalone Gnoppix. Use a service-owned `0700` state directory and `0600` regular file, protected from the desktop user. The closed record is `{version: 1, binding_id: UUID, binding_revision: u64, local_floor: u64, remote_floor: u64, pending_ack: bool}`. Replace by same-directory exclusive temporary write, file sync, atomic rename and directory sync. Missing, corrupt, inaccessible or mismatched state means off and reconciliation required. A failed write fences access immediately and cannot yield a successful acknowledgement.

The pair `(local_floor, remote_floor)` counts disable events, not enables. The connector alone advances the first counter; the bridge alone advances the second in the existing durable, owner-scoped Cozo binding. Either side fences reads and effects before committing its increment and setting `pending_ack`. On authenticated reconnect for the same binding, merge by componentwise maximum, invalidate all earlier consent and handles, durably record the merged pair, and acknowledge that exact pair. Clear pending only on the matching peer acknowledgement. A concurrent increment defeats a stale acknowledgement. Duplicate exchanges are harmless. Never carry consent across a changed binding. The bridge publishes effective access through MutationEngine to private SHM. The local file is a deny-only safety record, **not** a copy of grants, sealed state, app observations, credentials or a persisted enable. It works without a local 3tchedFS mount.

### Sealed `media_player` contract (R2.3b, R3–R4, R6)

Declare these types in `crates/op-plugins/src/state_plugins/media_player.rs`. `Read` is `cap.desktop.native.read@v1`; `Control` is `cap.desktop.native.control@v1`. Effects declare Control as primary and additionally require Read at discovery, admission and dispatch. No streamed grant qualifies.

| Type | Closed shape |
|---|---|
| `LaunchRef` | `{kind: \"launch\", id: UUID}` |
| `InstanceRef` | `{kind: \"instance\", id: UUID}` |
| `Choice` | `{label: string, target: LaunchRef or InstanceRef, actions: Action[]}`. Trusted label, 1–128 UTF-8 bytes; distinct action values. Launch references permit only `launch`; instances permit a subset of `status`, `pause`, `play`, `raise`. |
| `PlayerState` | `{instance: InstanceRef, playback: playing or paused or stopped or unknown, can_control: bool, can_play: bool, can_pause: bool, can_raise: bool}`. Flags reflect effective permissions and peer support; missing evidence never enables an action. |
| `PlayerError` | `{code: PlayerErrorCode}`. No bus diagnostics or private arguments. Use the existing operation envelope for correlation, not an agent-supplied receipt. |

References use unpredictable, per-association UUIDs, not resource IDs or bearer permissions. Resolve them only within the current requester, session, slot generation and pinned owner or installation definition. Do not serialize the mapping. A foreign or obsolete reference cannot reveal another session's state.

| Method | Input | Success result | Primary |
|---|---|---|---|
| `list` | `{}` | `{choices: Choice[]}` (at most 64; reject overflow rather than masking ambiguity) | Read |
| `status` | `{instance: InstanceRef}` | `PlayerState` | Read |
| `pause`, `play` | `{instance: InstanceRef}` | `{disposition: already_requested_state or accepted, observed: PlayerState}` | Control |
| `raise` | `{instance: InstanceRef}` | `{instance: InstanceRef, disposition: accepted, activation: observed or unconfirmed}` | Control |
| `launch` | `{application: LaunchRef}` | `{instance: InstanceRef, disposition: launched}` only after verifying the newly observed owner | Control |

`PlayerErrorCode` is a closed enum: `invalid_input`, `denied`, `desktop_unavailable`, `busy`, `unsupported`, `no_active_instance`, `ambiguous_target`, `stale_target`, `too_many_choices`, `provider_rejected`, `outcome_unknown`. Report no supported installation as `unsupported`; playback with no running player is `no_active_instance`. Clarify using only permitted `list` choices. An unauthorized foreign reference is `denied`, not an existence probe. Reject an overlapping call as `busy` before sending it. A known missing read is unavailable; an uncertain effect follows §7, never a definitive rejection. The bridge, not a player result, determines final receipt status.

## 9. Testing strategy and release boundaries

Use the [acceptance scenarios](requirements.md#acceptance-scenarios) as the test matrix. The following evidence complements, not replaces, those scenarios. No tests, installations or permissions are authorized by this design.

| Boundary | Evidence required on request |
|---|---|
| Confirmation | Chat and direct controls present the same private proposal. A copied proposal ID, forged JSON/header, generated button, different session, replaced carrier or duplicate acceptance cannot dispatch. A valid human decision releases only the original action. |
| Grant publication | Exercise a legacy document, valid scoped principal, group-owned entry, invalid target, missing readiness, expired interval, changed binding and grant replacement during confirmation. Verify atomic publication and no grant creation by generation. |
| Revocation and wire | Concurrent offline disables, stale acknowledgements, torn or missing local state, restart and fresh consent. Exercise exact record limits, one byte over, duplicate sequence, mismatched role, replay, login expiry and boot before login. |
| Signed records | Share fixed proof, guard-report and release vectors across the bridge and relevant Linux binaries. Reordered JSON keys must yield identical signed bytes. Include `u64::MAX`; reject rounded numeric substitutes, changed sender, subprotocol, epoch or body, and duplicate fields. |
| Rust contract and admission | Closed inputs and result validation; independent grant combinations; stale schema, mismatched resource, wrong caller, cancelled confirmation, concurrent duplicate and revocation races; tracker ordering and Personal-mode exclusions |
| Container and actual Gnoppix browser | Real chat turn without the agent; identical scope, confirmation, refusal and receipt semantics in chat and rendered controls; host start cannot enable a disabled definition; subsidiary collision tested outside the demo |
| Same WireGuard peer, wrong process | Try a different local user before the owner connects and while the owner is attached. Repeat with an unapproved same-UID process and a proof replayed on another TLS connection. None can reserve or displace the slot, submit consent, publish a result or learn the owner's applications. The authorized owner can still attach after the rejected first attempt. |
| Native XFCE | Real player launch and manual playback change, multiple owners, owner replacement, shared bus ambiguity, local disable while disconnected, lock and user switch, busy and lost replies. Check permitted fields only and ordinary input with the network disconnected |
| Managed standalone installation | Separate read grants; effective denial paths for every interactive account, restart and offline behavior, guard tampering, direct executor calls, replaced binding, lost acknowledgement, one authorized start and orderly stop without force |
| Resource bounds | Observe single-flight refusal and bounded memory under a stalled peer, cancellation on lease loss, no queued effects, no persistent execution slot during idle connections or human confirmation |

Removing the optional package revokes native access without changing backend administration or OS enforcement. An incompatible door, client, catalog or provider disables only the affected integration; rollback never restores old authority or replays work. Use the existing dev release process for authorized antix1 changes. Standalone package installation and hardening require separate approval. Neither a host build nor a release proves the remote application or managed policy is present.

## 10. Assumptions and open questions

**Assumptions.** The pilot uses a trusted standalone amd64 Gnoppix XFCE installation with systemd, login1 and a trustworthy package source. The operator controls the baseline and resource verifier provisioning separately from interactive users. A hostile root, compromised browser origin or offline image replacement is outside the assurance provided by the session proof. The non-subsidiary identity and separate fixtures are requirements, not verified live facts.

**Open pilot evidence.** Which installed OS and Rhythmbox package revisions meet the session and activation constraints? Which approved host and installation binding revisions and package digests will the operator admit? Can the standalone browser complete a real turn and can the exact supervisor fixtures meet the non-enabling and orderly-stop conditions? Record these during authorized pilot preparation. A failed prerequisite blocks the affected acceptance claim; it never broadens authority or selects a substitute.
