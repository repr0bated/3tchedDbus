# Design — Browser Desktop — V1

**Status:** Desktop-independent revision approved 2026-12-17. This replaces
the original fixed XFCE/Xvfb choice. The approved identity boundary, persistent
workspace and chatbot canvas remain. See [requirements](requirements.md) and
[implementation tasks](tasks.md). No guest, grant or release changes.

## Decision

**Chatbot streaming amendment (2026-12-28).** The chat UI is the workspace;
the conversation is one layer. [R3.9–3.11 and R6.2–6.4](requirements.md)
separate the live Svelte desktop from the transcript. The standalone desktop
client and its transport are outside this amendment.

**Desktop is a background mode of the existing chatbot workspace.** Selecting
**Open desktop** replaces the generated UI with a live view of the desktop
already installed in the guest. Chat, the model picker and navigation stay above it.
There is no separate desktop page, window or tab.

**Target Gnoppix first; select by display protocol, not distribution or desktop
name.** The guest owns its private graphical session and applications. A short
tracked operation attaches one revocable viewer over the existing authenticated
route. The guest chooses a native X11 or Wayland adapter for the verified session.
The browser and sealed operation are the same for both. Neither receives a
desktop selector. Closing the viewer releases input and capture, **not** the
desktop. Returning to unsaved work needs no recording or application replay.

**Desktop: Off (no graphics) / On demand** controls whether the managed
workspace may run. Set it at human provisioning and change it later in
workspace settings. It is not a grant. Disconnect preserves work; confirmed
disable requests shutdown. Chat does not depend on either adapter.

A viewer starts with input released. Control requires a deliberate user action,
sealed authority and native input permission. Guest screen-sharing consent is
not another 3tched login and is never bypassed. If a prompt can be answered
only inside a desktop the user cannot yet see, unattended capture is unavailable.

### Why this design

| Choice | Reason and tradeoff |
|---|---|
| Same-origin `/api/chat` desktop stream | The guest door pushes typed AI SDK parts over SSE. A return POST on the same route carries acknowledgements and authorized actions. No model prompt, second viewer, new listener or third-party relay. |
| One existing guest output, two native adapters | Native X11 reads the authorized screen. Wayland uses compositor-mediated capture and input. Both share the transport and controls. Compatibility depends on capabilities, not a list of supported desktop brands. No forced resolution, new compositor or replacement desktop. |
| Changed, independently decodable tiles | Preserves small text without an inter-frame video codec and avoids work on a static screen. A full-screen video workload consumes more bandwidth; V1 targets interactive desktop applications. |
| A guest-local Rust display agent, not a transparent VNC proxy | The input gate can reject stale events and reset held keys independently of the browser. No RFB password, general forwarding service, clipboard channel or direct access to an X socket from the web app. |

## Architecture and trust boundaries

```mermaid
flowchart LR
    B[Workspace canvas: Desktop under floating chat]
    R[Existing admitted login route]
    F[3tchedFS browser_tls]
    T[Runtime and execution tracker]
    subgraph Guest[One identity container]
        D[Guest TLS and UI door]
        A[Desktop agent: bound session and grants]
        X[Native X11 adapter]
        W[Wayland portal adapter]
        S[One installed desktop session]
    end
    B <-->|HTTPS: desktop SSE and return POSTs| R
    R <-->|opaque TLS| F
    F <-->|mounted stream| D
    D -->|carrier-bound mounted call| T
    T -->|scoped authority via mount| A
    D <-->|private guest data channel| A
    A <-->|X11 session| X
    A <-->|Wayland session| W
    X <-->|X server| S
    W <-->|PipeWire and permitted input| S
```

The host forwards ciphertext. It decides who may own the attachment, not what
the user sees or types. Only the guest terminates browser TLS. The application
never opens a WireGuard tunnel, accepts an SID1 from JavaScript or maps an
address, host name or request field to an identity.

### Guest buses and mounts

A container can run a private D-Bus session bus without running a graphical
desktop. The bus routes messages; the mount namespace exposes files. A D-Bus
name neither mounts 3tchedFS nor automatically exports its methods. The guest
door uses its own `/run/mounts/3tchedFS` for sealed calls. A narrow guest-local
D-Bus interface carries the restricted guard and local channel to the agent.
Use the guest service manager's bus for managed lifecycle requests and the
verified session user's bus for desktop portals. Neither bus is the host bus.
Do not start a graphical session just to obtain a bus, mirror every plugin
method, forward the host socket, or give JavaScript a generic bus client.

### Existing code versus proposed changes

| Boundary | Existing source | V1 change |
|---|---|---|
| Login and route | [Route adapter](../../../crates/op-grpc-bridge/src/bin/op-browser-route-adapter.rs), [login owner](../../../crates/op-grpc-bridge/src/browser_login_owner.rs), [SID1 checks](../../../crates/op-grpc-bridge/src/sid1_checks.rs), [generation registry](../../../crates/op-grpc-bridge/src/browser_route_generation.rs) | Reuse unchanged. The committed human binding and current login generation are both required; a lifetime session ID alone is insufficient. |
| Browser carrier | [Sealed declaration](../../../crates/op-plugins/src/state_plugins/browser_carrier.rs), [runtime FUSE owner](../../../crates/op-grpc-bridge/src/runtime_fuse.rs) | Retain `browser_carrier.browser_tls` and its own capability. Bind a desktop call to the actual accepted stream, not just a mount for the same identity. |
| Guest web app | [TLS transport](../../../crates/op-grpc-bridge/src/tls_door.rs), [door](../../../crates/op-grpc-bridge/src/container_ui_door.rs), [desktop turn](../../../crates/op-grpc-bridge/src/desktop_turn.rs) | Keep the current routes. Bind the desktop response and its return traffic to the admitted viewer. Preserve carrier provenance, permit and shutdown signal. |
| Operations | [Mounted calls](../../../crates/_3tched-fs/src/mounted.rs), [FUSE handles](../../../crates/_3tched-fs/src/fuse_fs.rs), [Runtime](../../../crates/op-grpc-bridge/src/runtime.rs) | Add one sealed `browser_desktop` plugin, its tracked native owner and a descriptor-bound authorization guard. No new gRPC service or identity endpoint. |
| Provisioning | [Identity schema](../../../crates/op-plugins/src/state_plugins/identity_sled.rs), [retained owner](../../../crates/op-grpc-bridge/src/runtime_identity_owner.rs), [native attachment](../../../crates/op-grpc-bridge/src/runtime_identity_native.rs) | Initialize a per-human-container graphics policy with the existing adoption transaction. The current native plan pins an existing guest. The new choice is not a new provisioning or storage path. |
| UI | [Pinned 3tched.com source](../../../vendor/3tched-ui/source.pin.json), [Golden selector](../../../deploy/lib/golden/ui-stage.sh) | Use the `src/container-chat/` SvelteKit app, its json-render catalog and `canvas/registry/`. No change to the historical vendored app. |
| Guest workspace | [Systemd seed preparation](../../../deploy/seed/make-systemd-seed.sh) | Use the installed session and guest-approved startup path. Package the agent separately from desktop installation. Preserve boot, login, lock and compositor settings. |

The mounted TLS stream, a generic method call and an active desktop are **not**
interchangeable. Today the TLS service also accepts loopback connections, and
`accept_duplex` does not furnish a desktop authorization guard. Both gaps must
be closed before enabling Desktop. A mount without that support fails closed;
there is no legacy SNI, alias-port or host-display fallback.

## Provisioning and the Desktop switch (R7)

Use one `DesktopMode` value (`off` or `on_demand`) shared by the sealed
provisioning and desktop contracts. Do not add a competing boolean, local
storage preference, environment override or shared Incus profile switch.
The default is `off` for newly provisioned containers.

| Desired mode | Observed state | What the user can do |
|---|---|---|
| Off | Inactive | Use chat and settings. No graphical services or viewer. |
| On demand | Inactive | Open explicitly. Start only with permission and a configured guest launch path. |
| On demand | Starting, attached or running without a viewer | Cancel, disconnect or reattach as appropriate. The workspace survives ordinary disconnect. |
| Off | Stopping, blocked or unknown | Chat stays available. Desktop cannot open. Show **Stop pending**, not successful shutdown. |

### Store the decision once

- Extend the schema-derived provisioning form and typed human preparation and
  provision inputs with `desktop_mode`. Resolve the selection in preflight;
  display it in the confirmation and bind it to the authorized provisioning
  request. The existing external plan digest, caller, expected revision, native
  UUID and `attach_existing_human` checks still apply. The mode cannot author
  an instance, command, package list or mount. Other creation modes cannot opt in.
- Use the existing [Cozo native adoption transaction](../../../crates/op-cozo-store/src/identity_transactions/native_attachment.rs)
  to commit the initial mode and its revision with the human binding. Keep
  immutable initial request evidence alongside the operation so a retry with a
  different choice conflicts; replay never reapplies an old choice. Do not
  rewrite historic plan bytes or invalidate old plan digests. Reattachment,
  rename, root upgrade and ordinary sign-in preserve current policy.
- Store mutable policy under the stable owner plus native UUID, not a tab,
  transient login, container name or SID1 credential. Only the identity-bound
  mutation owner changes it. Publish committed private mode, revision and
  observed phase through MutationEngine. A missing old record denies new
  opens but is not a stop instruction. Never treat missing data as proof of
  inactivity. No automatic migration of running sessions.
- Off means no managed GUI at boot or on login. Preserve Gnoppix's packages,
  home and text-boot configuration. Reject a conflicting auto-start setup in
  preflight instead of claiming a headless guest or changing unrelated services.
  On the reported Gnoppix fixture the enabled guest CRD service conflicted
  with no-graphics provisioning even though LightDM is masked. **Delta
  2026-12-17:** CRD is retired (operation `f5d38dfb`, completed 16:35Z); no
  X11/PAM session remains and nothing enabled starts one, so the guest now
  boots without graphics. Leftover CRD config files are not a session.
  See the [requirements delta](requirements.md#existing-contract-and-scope).
  A non-graphical door can read or change policy without starting the agent.

### Change it later

Render the same choice in the trusted workspace settings catalog, independent
of a live viewer. Use the existing private state feed for mode, phase and
revision. A separate sealed `browser_desktop.set_mode` mutation requires
`cap.desktop.configure@v1` for the bound human workspace. It takes the desired
mode and expected revision, never an identity, display or process selector.
Use the normal mounted call, `Runtime::call`, `Running` and terminal receipt
path. The active-view guard is not a prerequisite for settings. Configure,
view, start and control never imply one another.

The guest UI accepts settings calls only on the mounted browser carrier. The
host requires a direct human mount operation, not a prepared tool call. A
`confirmation` in `SetModeOutput` means the state is unchanged: warn that
applications will close and unsaved work may be lost. Send it back only with
the confirmed Off request. Cancel by discarding it. The bridge keeps only
a digest and its exact target for 60 seconds, with one outstanding warning
per workspace and at most 128 per runtime. A new warning replaces the old
one. Never put this value in state, logs, chat or the ledger.

1. For **On demand**, compare and commit the new policy. Do not claim a slot,
   launch a desktop, open a portal or take focus. Missing native support stays
   unavailable. A mode update does not elevate an existing viewer.
2. For **Off**, check the policy revision and observed workspace generation
   under the same coordinator as open/start. If a session is starting or
   running, first return **Confirmation required** with a warning and an
   expiring, single-use confirmation bound to caller, native owner, revision,
   job/session generation and requested change. Cancel changes nothing.
   Recheck on confirmation. A changed target requires fresh confirmation.
3. Commit Off and a durable stop intent together, fencing new admissions and
   old callbacks before releasing the coordinator. Revoke the viewer, cancel
   consent and release held input. A start already accepted stays accounted
   for: reconcile that exact job and stop only the resulting owned generation.
   Never wake the guest or spawn a desktop to turn it off.
   A change to Off without a known generation records an untargeted pending
   intent. Only positive absence evidence can clear it; it cannot acquire
   a later target. Repeating an already settled Off does not create intent.
4. Via the trusted guest door and existing session owner, request orderly
   desktop logout over guest D-Bus. Target only the verified managed graphical
   session, not the user manager, bus, chat, container or all processes of a UID.
   Release the execution gate after bounded dispatch. **Policy accepted** is
   not **Stopped**. Observe session exit, agent exit and resource release
   before reporting Off complete. Do not kill applications, bypass inhibitors
   or alter the installed desktop.
5. On timeout, unknown ownership, blocked logout or unreachable guest, retain
   Off and show the outstanding stop. **Retry stop** uses a fresh authorized
   call and the original fenced intent. Do not retarget a replacement session
   or re-enable while an old stop can still land. Reconcile from committed
   state and guest lifecycle events after restart, never by polling or blind
   replay. An unmanaged session requires its own owner's intervention.

## Capacity and isolation (R8)

Run capture and encoding inside the guest, not in the host bridge. Reuse
the existing door and session bus. No extra compositor, streaming daemon or
worker per provisioned identity. Start the agent only for an admitted open;
drop it after detach. The existing guest owner reports workspace exits
independently of viewer lifetime. A disconnected desktop still uses its
application and display memory, but sends no frames and retains no encoder.

| Resource | Reserve | Release |
|---|---|---|
| Resident managed workspace | Before a cold job; count an existing workspace once, including disconnected ones | Verified workspace exit or proven failed start, not viewer disconnect |
| Concurrent start | Before submitting the authorized fixed job | Verified readiness or terminal failure; uncertain jobs keep their charge |
| Viewer, buffer bytes and encoding capacity | After view authorization, before dispatch, with a bounded maximum for one output | Revoke/close after canceling work and releasing buffers, even on silent loss |
| Per-frame work | Nonblocking permit within the guest's assigned budget | On completion or cancellation; coalesce dirty regions rather than queue work |

One host coordinator accounts for the shared capacity of all its guests.
Reserve the required bundle atomically with the viewer claim; when preparation
discovers a cold start, secure its additional slots before permitting the job.
Never wait for free capacity inside `ExecutionAdmission`. A shortfall releases
unused reservations and returns **Desktop busy** only to an authorized caller.
Distinguish this from **Desktop already in use**. Keep separate headroom for
chat, control release and shutdown; reducing limits blocks new work rather
than evicting existing sessions. Local admission must not assume a global
cross-host reservation or permit the same native workspace on two owners.

Configure finite host ceilings through the existing one-setting-per-file
mechanism. Account for native buffers, working tiles, socket queues and
browser credit separately. The 512 KiB credit window is not a memory cap for
the whole stream. On a larger output, reserve any increase before allocating;
if unavailable, close the viewer safely. Enforce the guest's own CPU and
memory budgets as well. If the bridge restarts, recover resident and pending
jobs from durable ownership and guest evidence before reopening admission.
Release once by matching claim and generation. Unknown state never becomes
free capacity by timeout alone.

Size hosts from measured resident memory, active encoder cost, bandwidth and
reserved chat capacity. For example, a 1920×1080 RGB24 image is 6,220,800
bytes; ten simultaneous uncompressed first images are about 62 MB before
overhead. Limit simultaneous starts and deliveries rather than promising a
fixed users-per-host ratio. Only aggregate counts, pressure and refusal classes
are needed for sizing. No frames, titles, user labels or input telemetry.

This bounds the streaming load, not the throughput of the existing serialized
root execution gate. Reserve in constant time without scanning all identities.
Measure queue wait separately from preparation and first paint. Bound pending
opens before enqueueing, reject overload without revealing another workspace
and preserve admission for unrelated calls. Simultaneous cold opens do not
make tracked root calls parallel. Slow native preparation is a scaling limit
even with idle encoders. No admission lock may span consent or frame delivery.

## Connection and admission (R1, R2, R6)

### Browser entry

The existing workspace loads normally without claiming a viewer or starting
a graphical session. **Open desktop** is a trusted shell action, not a link. It
selects the desktop background in the current workspace and posts a desktop
attachment request to `/api/chat` without conversation messages. The guest
pushes updates without invoking a model. Only the user's
**Open desktop** or **Reconnect** action can attach. A generated spec, saved
gallery entry, chat message or restored browser state cannot trigger it.

The guest door requires a live **mounted** TLS connection. The accept branch
supplies a private request extension retaining that stream's handle. Check
the return carrier against the original viewer on every return POST; the
turn ID correlates traffic but grants no access. Reject direct loopback,
missing or multiple origins, `null`, mismatched authority, foreign origins,
query strings and caller-supplied identity headers.
Match the canonical HTTPS origin including effective port against the exact
provisioned guest UI origin, not a wildcard certificate or a reflected Host.
If that trusted value is absent, Desktop is unavailable. Use the existing
one-setting-per-file convention for any required origin setting.

Protect every SPA document that can host the workspace with
`frame-ancestors 'none'`, same-origin scripts and a `connect-src` that permits
the existing same-origin UI traffic. Switching canvas modes does not load
a new document or change its security policy. Use `no-store` for sensitive
responses and retain the TLS permit for the stream lifetime. Opening the
transport does not authorize workspace metadata, pixels or input.

### Sealed contract

The proposed viewer and settings methods belong in one `PluginSchema` in
`crates/op-plugins/src/state_plugins/browser_desktop.rs`, registered through
`default_registry::PluginReg`. Generate catalog, operation declarations and
capability metadata from it. These are **not** existing grants.

Native contracts come from upstream, not from restating method signatures.
Seal the guest-facing [XDG portal introspection XML at 1.22.2](https://github.com/flatpak/xdg-desktop-portal/tree/0340706c212713ed76c5303417dea4c6ebd8edca/data)
for `ScreenCast`, `RemoteDesktop`, `Request` and `Session` with `open`.
These describe native calls, not additional browser operations. Keep portal
handles, options, file descriptors and signals inside the verified guest.
For X11, use the typed bindings generated from
[X.Org's XCB protocol definitions](https://lists.x.org/archives/xorg-announce/2024-April/003506.html)
rather than authoring request or event layouts. Neither upstream protocol
defines the container's graphics policy, admission checks or grants.

| Contract | Meaning |
|---|---|
| `browser_desktop.open({})` | A mutation requiring `cap.desktop.view@v1`. Reject unknown fields. The backend reserves a single viewer and prepares a guest attachment, not a persistent access token. |
| `browser_desktop.set_mode` | Configure only this human workspace using `mode`, `expected_revision` and, when needed, the bound stop confirmation. Requires `cap.desktop.configure@v1`. Returns committed policy and actual stop progress, not a viewer. |
| `cap.desktop.start@v1` | Additional authority to request the one approved launch **only** when the designated user's session is proven absent. Never implied by view. |
| `cap.desktop.control@v1` | Additional authority for an input channel on this viewer. Never implies view, start or keyboard capture. |
| Completed result | `disposition: existing \| start_accepted`, `access: view \| control_permitted`. This is a sealed policy ceiling, not a native grant or proof of usable pixels. Report actual readiness and control through the live viewer. No PID, display selector, secret or reusable handle. |

All checks use the same verified caller and sealed declarations. Exclude
service, chatbot and subsidiary callers. Require the exact human's own active,
anchored, unexpired WireGuard-bound record, transport scope, committed SID1,
genesis, native UUID, process/namespace binding, mount instance, route lease
and current schema pins. Require the browser carrier grant independently.
Only after view admission may a caller learn **busy** or **unavailable**.
A missing start grant cannot cause startup; a missing control grant produces
**View only**. Never add a grant to make discovery or a demo succeed.

### Bind the operation to the connection

The proposed guard is the small amount of new infrastructure this design
needs. A generic `CallMethod` carrying a session string would let another tab
or caller claim the same desktop. A bearer ticket in a URL would be replayable.

1. On the accepted `browser_tls` file description, the guest door requests a
   one-use binding for the mounted `browser_desktop.open` call. Extend the
   existing prepared-call mechanism: the bridge records the actual carrier,
   live lease, mount, caller, target, schema pin and server-generated operation
   ID. The private binding expires after five seconds or on carrier close.
   Never send it to the browser or place it in method arguments.
2. Bind the actual `call` FD before its first write. Consume the binding once,
   compare every recorded field and require it in the runtime owner as well as
   at FUSE admission. Reject ordinary unbound calls, other FDs, expired binds,
   replay and target substitution, including through generic RPC or tools.
3. Before writing the call, open a separate pollable **guard** FD on the
   same mounted operation using a new restricted handle mode. Bind it once
   to the prepared call, not by opening the next pending operation. A second
   guard, duplicates across mount instances and attempts to reuse a consumed
   binding fail. This is an extension of the FUSE handle contract, not a new
   listener. A duplicated `call` FD would share its rights and is unsuitable.
   The guard supports only preparation, authority checks, wakeups and release;
   it cannot write a method, read a receipt or access the TLS stream.
   Its states are `pending`, `prepare`, `active_view`, `active_control`
   and terminal `closed`. Only the runtime advances authority. Unsupported
   mounts refuse before effects. Keep the carrier binding through stream closure.
4. Submit the empty-argument call on the normal FD. Service guard notifications
   independently of the blocking call and `fsync`. On `prepare` only, pass the
   bound guard and one end of a bounded guest-local socket pair to the fixed
   agent by authenticated D-Bus FD passing. Keep the other end at the door.
   When Off, denied or at capacity, the runtime never issues `prepare`.
5. D-Bus policy admits only the packaged door service. The agent verifies the
   guard against its own mount and pins the unique bus peer. No path, command,
   UID, FD destination or transport address comes from the browser. Carrier
   close, lost agent peer or failed receipt confirmation invalidates the
   attachment even if another process retained a descriptor copy.

The guard transfers **less** authority than the call: no method dispatch,
credential reads or general access to the carrier. Its preparation exchange
contains only typed lifecycle and capacity decisions (`existing`, `need_start`,
`start_accepted`, `busy`, `unavailable`, `denied`). No media or input crosses
that exchange. The operation receipt remains readable only by the door.
Mount support must enforce those
rights on the handles it hands out, not rely on cooperative use of a raw FD.

### Tracked handoff, not a session-long call

```mermaid
sequenceDiagram
    participant UI as Browser
    participant Door as Guest door
    participant RT as Runtime / tracker
    participant Agent as Guest agent
    UI->>Door: Explicit Open, POST /api/chat (desktop attachment)
    Door->>RT: Bound 3tchedFS open({})
    RT->>RT: Revalidate mode, commit Running, reserve viewer
    RT-->>Door: Prepare on the bound guard
    Door->>Agent: Activate with guard and guest socket
    Agent->>Agent: Resolve the live workspace
    opt No session exists
        Agent->>RT: Request start decision on guard
        RT-->>Agent: Authorize only with current policy and capacity
        Agent->>Agent: Submit approved job if authorized
    end
    Agent-->>RT: Existing or start accepted
    RT->>RT: Commit receipt and release execution gate
    RT-->>Door: Mounted receipt
    Door->>RT: Confirm matched receipt on same binding
    RT-->>Agent: Activate guard if still authorized
    Agent-->>Door: Ready, layout and initial viewport content
    Door-->>UI: Status, fresh tree and viewport baselines
    UI-->>Door: Presented after paint, input still released
    loop While attached
        Door-->>UI: Layout patches, changed viewport tiles or status
        UI-->>Door: Credit during decode, Presented after viewport paint
    end
```

`Runtime::call` owns the operation. Before activating the agent require
committed On demand policy and an admitted viewer reservation. The door can
prepare the guard and socket pair locally, but passes them to the agent only
after the runtime signals `prepare` under tracker `Running`. Require a second
positive decision for a cold job, including current start authority, policy
revision and available resident/start slots. A job acknowledgement is not
proof that the desktop is ready to paint.
Bound the preparation exchange to two seconds inside the execution gate. A
missing answer after submission is an uncertain outcome, never a safe retry.

`ExecutionAdmission` serializes root operations. Never retain its guard during
workspace startup, native consent, encoding, socket I/O or the user's session. Follow the
[retained monitor pattern](../../../crates/op-grpc-bridge/src/runtime_network.rs):
create the resource under `Running`, hold back disclosure until completion,
and cancel if completion fails. The door verifies the mounted result, operation,
method and terminal proof before confirming it. The bridge also requires its
own completed tracker state and current authority. A missing or mismatched
receipt releases the claim, disables the stream and reports **outcome unknown**.
Reconcile the original operation and guest job before another start.

The resulting stream is the data plane of that admitted resource. Frames and
input records cannot dispatch methods. Releasing it is mandatory cleanup, not
a second user operation that needs a still-valid grant. A fresh attachment
always enters `Runtime::call` again.

## Resolve the installed workspace (R2, R5)

Keep three facts distinct on Gnoppix and every other guest:

| Evidence | What it establishes | What it cannot establish |
|---|---|---|
| Installed X/Wayland session entries and packages | Which environments the image contains | Which one runs, who owns it or whether it can be captured |
| Guest-managed default and approved fixed start unit | Which existing session may be started when none is active | Permission to start or authority to replace another session |
| Guest session manager, process owner, server/compositor peer and output | Which live workspace and protocol can be bound now | Sealed permission to view or control |

Gnoppix’s former external CRD service is retired. Jeremy has
[approved on-demand cold startup](requirements.md#approval-record) of his
chosen session in his bound guest. The session entry is not a service unit;
the runtime checks below still apply.

On any guest, an external service’s name and state establish
no display or socket, login1 session, unit ownership, lock state or native
access. For an explicitly designated service, use typed guest D-Bus checks
to bind its active invocation and owner to the designated UID, namespace,
user bus and live native peer. Reuse only after the same ownership, lock and
access checks as any other session. Never duplicate, take over or stop the
external service. Inspect installation evidence only on an authorized fixture,
not via a new production filesystem crawler.
Do not infer a live desktop from a distribution, executable name, environment
variable, X socket or `.desktop` file. Never execute a discovered `Exec=` value.

### Resolve once per attachment

1. After tracked admission, bind to the designated non-root user's private
   session in the exact guest. Use guest session-manager evidence or the
   invocation of its approved managed unit for a headless session. Verify UID,
   lifetime, namespace, session bus and display peer. Zero, one and uncertain
   matches are distinct results. Multiple matches or uncertainty fail closed.
2. Prefer the unique live session even when the configured default differs.
   A Wayland session may expose `DISPLAY` through XWayland. That is still
   Wayland: XWayland sees only a subset and must not be a capture fallback.
   Missing or denied native access means unavailable, not “no session.”
3. Only a proven absence plus start permission permits the agent to request
   the guest's **one preconfigured unit** through the [guest service manager's
   D-Bus interface](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html).
   The unit starts the installed desktop with its existing settings and home.
   It may use an existing headless display facility. No approved launch path
   means attach-only support. Do not start a different DE, X server, compositor,
   display manager or auto-login to work around missing support.
4. Keep one job per workspace through cancellation or late completion. Return
   job acceptance promptly, then wait outside the execution gate. Re-resolve
   and verify the resulting session, protocol and owner before capture. Never
   attach a late result to a cancelled viewer or submit a second job while
   reconciling the first. Clean up only failed, unready resources owned by it.
5. The restricted guest agent runs separately from desktop apps. Where access
   requires the session user's bus, use the session owner's scoped integration
   bound to the same guard, not a host bus or blanket access to other users.
   It cannot choose an arbitrary bus, unit, command, UID, display or output.

A ready workspace is never a child of the viewer, capture session or door.
Their failure must leave applications running. Only existing guest policy,
logout or guest shutdown may end the workspace. Nothing restores applications
across a guest restart. Chat-only guests continue to work.

### Gnoppix cold-start prerequisites (task 14)

**Attach-only unless all prerequisites match.** These are requirements for a
separately approved guest release, not installation instructions or evidence
of live support. Never substitute Xvfb, CRD, a display manager or auto-login.

- **Host binding.** [The verifier](../../../crates/op-grpc-bridge/src/desktop_authority.rs)
  reads `/etc/op-dbus/env/OP_DESKTOP_START_BINDING`, not an environment variable.
  It requires a single-link regular file, `root:root` 0600, under root-owned
  directories without symlinks or group/other write access. Its entire value is
  `principal_uuid:native_uuid` (canonical lowercase, non-nil, optional final LF):
  the approved human principal and the bound guest's `volatile.uuid`, not a
  session, label or storage UUID. A missing, unreadable or mismatched pin
  forbids startup. A match grants nothing.
- **Guest PID 1.** `/etc/systemd/system/desktop-workspace.service` must be
  static, loaded and current, with no aliases, overrides, triggers or hooks.
  The entire `[Unit]` section is `Description=Managed guest desktop`.
  `[Service]` contains only these directives, in order: `Type=exec`,
  `User=gnoppix` (uniquely UID 1000), `PAMName=desktop-workspace`,
  `WorkingDirectory=/etc/X11`, `NoNewPrivileges=no` (the session runs
  commands as root through sudo), `Restart=no`,
  one `Environment` line and the `ExecStart` below. The exact environment is
  `XDG_SESSION_TYPE=x11 XDG_SESSION_CLASS=user XDG_SESSION_DESKTOP=xfce PATH=/usr/bin:/bin DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus`.
  The protected PAM service retains `common-account` checks and requires
  `pam_systemd` registration for a seatless X11 login with the existing home
  and that user's own bus.
- **Fixed launch.** Require the protected `xfce.desktop` (`Exec=startxfce4`),
  `xinit`, `xauth`, `mcookie`, `xfce4-session` and Xorg dummy driver.
  `WorkingDirectory=/etc/X11` keeps the non-root server's relative
  [profile lookup](https://sources.debian.org/src/xorg-server/2%3A21.1.16-1.3%2Bdeb13u4/hw/xfree86/common/xf86Config.c/#L76)
  out of the home directory. The sole `ExecStart` is
  `/usr/bin/startx /usr/bin/startxfce4 -- /usr/lib/xorg/Xorg -nolisten tcp -config opdbus-desktop.conf`.
  The protected `/etc/X11/opdbus-desktop.conf` must match the
  [guest verifier](../../../crates/op-grpc-bridge/src/desktop_launch.rs):
  one dummy screen, no device or GPU auto-configuration or VT switching.
  The guest selects one `Modes` value, e.g. `"1920x1080"`. Width 640–3840
  and height 480–2160 must **also** fit 16384 KiB at 32 bits per pixel with
  each row rounded up to 256 bytes; 3840×2160 fails that bound. Use the actual
  native output geometry, not the configured mode, for capture. The verifier
  permits protected vendor input classes and Debian's Apple-only display
  quirk, not additional server profiles. Never remove package defaults to
  pass these checks or relax X authorization.

Require masked LightDM and `display-manager.service`, no login sessions,
UID 1000 runtime, local display, active CRD or competing jobs, and a dead,
inactive launch unit. Only the root guest door submits
`StartUnit("desktop-workspace.service", "fail")` for the agent after rechecking
absence, authority and capacity within the two-second Prepare window.
Outside the execution gate, match the exact job and new invocation to
the unlocked PAM leader, session scope, sole local Xorg display and verified
socket peer. On the pinned user bus verify `org.xfce.SessionManager` belongs to
`/usr/bin/xfce4-session` in that scope. Watch
[`StateChanged` before `GetState`](https://github.com/xfce-mirror/xfce4-session/blob/xfce4-session-4.20.2/xfce4-session/xfsm-manager-dbus.xml#L49-L67)
on `/org/xfce/SessionManager`, interface `org.xfce.Session.Manager`; require
idle (`1`). Watch lock, exit and owner replacement. At 30 seconds from Open,
cancel an unready attachment and reconcile the same job. Never retry on timeout.

### Native adapter contract

Use an internal Rust interface in the guest, not another plugin, public route
or browser option. Exactly one adapter owns a viewer. The agent owns the claim,
authorization fence, focus epochs, held state, frame credits and cancellation.
Adapters cannot grant themselves access or issue control-plane operations.

| Operation | Contract |
|---|---|
| Bind | Accept the verified native session and live guard. Pin owner generation, one full output and the adapter's lifetime notifications. Return capture readiness and separately supported input. No bytes before receipt confirmation. |
| Capture | Produce bounded frame updates with dimensions, orientation, damage and either cursor metadata or an embedded cursor. Keep native handles private. Release producer buffers immediately after consuming them. |
| Request control / inject | After user intent, intersect current sealed control with native keyboard, pointer, output mapping and reset support. Recheck before each validated batch. Never switch adapters on failure. |
| Release / close | Stop new work, undo held events, drop input and capture resources, cancel outstanding requests and forget handles. Idempotent and scoped to the same owner. Never log out the workspace. |

A display environment such as XFCE, Cinnamon, MATE, LXQt, GNOME or Plasma is
not itself a backend. The same environment can use different protocols.
Both usable capture and reliable owner/lock notifications are mandatory. A
missing input facility alone gives **View only**. Native grants never enlarge
sealed grants. Unsupported native sessions report **Desktop unavailable** only
to an admitted viewer.

### Native X11

Bind one authorized guest-local X connection using [X authorization](https://www.x.org/releases/current/doc/man/man7/Xsecurity.7.xhtml)
already managed for the session. Verify the server peer, screen, UID and
session association. Do not publish, replace or copy the user's credentials,
disable access control, change compositing or open X TCP. Use [x11rb](https://docs.rs/x11rb/latest/x11rb/protocol/index.html)
with DAMAGE, XFixes and pointer events; require a real full-screen capture
including composited windows. XKB and [XTEST](https://www.x.org/releases/current/doc/libXtst/xtestlib.html)
are additional input requirements, not prerequisites to view. Restrict XTEST
to the guarded injection path. X11 itself does not separate read and write
privileges on an ordinary trusted connection. No raw X connection reaches the
browser or arbitrary guest processes.

### Wayland

Use the verified session's [ScreenCast portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.ScreenCast.html)
and its restricted PipeWire remote. Query actual capabilities, not compositor
brand. After activation create a non-persistent session, select a single monitor
(not a window or new virtual display), request a supported cursor mode and
start. Require the selected stream to match the one designated output. Open
only the returned PipeWire FD. Prefer the stream serial where available;
never reuse a node number after loss. Close on an unverifiable source.

Viewing alone never requests devices. On an explicit control request with
sealed permission, use the [RemoteDesktop portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html):
create a non-persistent session, select keyboard and pointer only, use
`ScreenCast.SelectSources` on that handle and start it through `RemoteDesktop`.
Prove that the authorized monitor is the one currently shown. Use
`ConnectToEIS` and the matching `mapping_id` on the absolute input region;
require both usable devices. Never mix EIS with portal `Notify*` events. Use
the existing capture stream for viewing, not a second video subscription.
If the compositor cannot grant a matching input session, retain the original
authorized view without control. Never request clipboard or global devices.

Consent may require a local decision. Show a cancellable waiting state, not an
extra login. Do not click through prompts, restore tokens, persist permissions
or expose a general PipeWire socket. Cancel pending requests on user cancel,
focus loss during control negotiation, timeout or guard invalidation. Close
late successful handles without using them. Bound initial consent by the
30-second Open deadline; bound an input request separately to 30 seconds,
then return to view-only. A headless guest that cannot approve capture needs
a compatible, guest-authorized sharing facility; otherwise it is unavailable.

### Owner changes and lock state

On lock or unlock reset input, invalidate pending decodes and clear the viewer.
Show only a verified native lock surface if sharing remains permitted; otherwise
stop capture. Never provide unlock credentials. A changed owner, output
replacement, server exit, portal closure or lost capture stream ends the
attachment. Loss of only the input channel releases control and preserves an
independently valid view. A fresh attachment always resolves the session again.

## State and revocation model (R1, R4–R6)

| Record | Owner and lifetime | Contents |
|---|---|---|
| Workspace | Guest session owner, until workspace exit | Designated UID, session lifetime, native display peer, protocol, verified output and readiness. One bound workspace per guest; no lookup by client ID. |
| Viewer claim | Runtime, until release or invalidation | Slot keyed by stable identity workspace, not tab or login generation. Value pins operation ID, route generation, native binding, mount and schema pins. Compare-and-remove only the matching claim. |
| Guard | Runtime and mounted FD, at most one attachment | Revocation wake, current view/control mask and monotonic authority revision. No bearer credential. A new login cannot adopt it. |
| Mode and capacity | Identity policy owner and host coordinator | Bind the policy revision and resource reservations to the exact claim. A switch to Off invalidates it before new capture, input or late startup can proceed. |
| Display and input | Guest agent and tab, volatile | Display epoch, frame and input sequences, focus epoch, held keys/buttons, credits and dirty tile set. Never serialized as plugin state. |
| Lifecycle observation | MutationEngine, private committed SHM | Only policy-permitted phase, disposition, reason class and correlation. Publish changes after commit. No new database or alternate event ledger. |

The host arms route, expiry, mount, identity publication, schema and grant
invalidation **before** its final admission read. Reuse the route lease's wake
and shutdown. Add change notification for the [atomic grant projection](../../../crates/op-grpc-bridge/src/bin/op-grants-materializer.rs):
watch its parent for replacement, not a stale file inode. On changes, freeze
new work and re-evaluate exact principal grants through the existing runtime.
Lost watches, overflow, unreadable state or a broken guard close the attachment.
Do not wait for an input event, heartbeat or next login to notice a revocation.

A wake alone is not authorization. Serialize invalidation and guard decisions
at the runtime. Before admitting a capture batch, releasing its output or
injecting an input batch, the agent obtains a current decision on the bound
guard, including the applicable grant and revision. Never send payloads in
these checks. No reusable permit or offline grace period. Reject a changed
revision at delivery, discard queued data and fence asynchronous completions by
attachment and display epoch. A grant update that removes only control resets
held input and leaves authorized viewing intact. A grant increase cannot start
capture or seize focus; reconnect to acquire new rights.

On loss of view, expiry, logout, replacement, display-owner change or shutdown,
close the gate first, then stop production, reset held input, discard buffers,
close the socket and compare-release the claim. Invalidation must not need a
free root execution slot. On agent loss, the input owner must reset only this
viewer's held state against the original display. Require proven device teardown
on Wayland or reconciliation by the surviving session owner on X11. If reset
cannot be confirmed, refuse further control rather than releasing unrelated
keys on a new display. Already delivered pixels cannot be recalled; the client
blanks on invalidation or transport loss.

## Display transport (R3, R5)

### Chatbot UI data parts

The sealed `browser_desktop` operation through D-Bus and the identity's
3tchedFS/FUSE mount owns admission, rights and revocation (R6.2). These are
not AI SDK parts. The guest door streams only the admitted viewer's data.
A part cannot invoke a plugin, authorize input or substitute for a receipt.

Use the four part types in [R3.10](requirements.md). Validate each payload
before updating the attachment's Svelte state. Reconcile `data-xfce-tree` by
`desktop-root` and `data-xfce-status` by subsystem. A replacement tree
supersedes its prior revision. Apply `data-xfce-patch` in sequence against
the matching base; gaps require a fresh tree. Route `data-xfce-pixel` only
to the matching live window and viewport generation. Both update types use
`transient: true` and no part ID. Retiring a window cancels its pending
decodes, even if a later window reuses its ID. Never silently omit oversized
changes: split at bounded record boundaries or resynchronize.

The desktop stream has its own reducer, not the conversation's message list.
Neither a long-lived stream nor an update burst appends conversation parts.
On reattachment start empty; no replay from browser history or model memory.

### Display records and flow control

The following records describe display and return semantics, not extra
AI SDK part types. Frame, base and paint state belong to the addressed
viewport. The browser never supplies a plugin name or native command.
The bounded binary record uses a fixed header (kind, display epoch, sequence and body
length), unsigned network-order integers, and typed bodies. Reject unknown
kinds, wrong direction, inconsistent lengths, invalid ordering and overflow
before allocating or applying data. Sequence numbers are per direction and
connection; close before wrap. Epochs are counters, not identity credentials.

| Direction | Records and meaning |
|---|---|
| Guest → tab | `STATE` (starting, ready, view-only, interrupted or terminal reason), `BEGIN` (frame, base, size, full/partial, tile count), `TILE` (grid position, dimensions, encoding, pixels), `END` (frame), `CURSOR` (position, hotspot and optional shape), `FOCUS` (accepted/released, epoch), `PING` (challenge). |
| Tab → guest | `CREDIT` (cumulative bytes consumed), `PRESENTED` (complete frame displayed), `RESYNC`, `FOCUS_REQUEST`, `RELEASE`, `INPUT` (focus epoch, displayed frame, ordered events), `PONG` (challenge), `DISCONNECT`. |

**Capture.** Both adapters produce a complete first image, followed by updates
on native events. Normalize orientation, crop and pixel format before tiling.
Use a `ceil(width / 128) × ceil(height / 128)` dirty bitmap and clip both edges.
Validate nonzero dimensions, checked stride, offsets and decoded byte counts
against fixed per-viewer budgets before allocating. V1 accepts up to 3,840
pixels per side and 8,294,400 pixels total. Reject unsupported modes rather
than changing the guest. The 1920×1080 acceptance case is not a forced mode.

- **X11:** Subscribe to [DAMAGE](https://www.x.org/releases/current/doc/damageproto/damageproto.txt)
  before reading. Subtract pending regions before batching adjacent reads so
  concurrent changes remain dirty. Honor depth, masks, byte order and stride.
  Track pointer motion independently and use XFixes for cursor shape.
- **Wayland:** Consume frames from the portal PipeWire stream. Honor negotiated
  buffer format, crop, transform, damage and cursor mode. If damage is absent,
  compare tiles in the latest delivered buffer against the last committed base
  in memory. Return producer buffers promptly; never hold them for browser
  credit. Coalesce pending changes and force a full refresh on discontinuity.
  For an embedded cursor, hide the separate overlay; otherwise update cursor
  metadata even without pixel damage. Require a visible cursor in one mode.

`BEGIN` carries the presented width, height and cursor mode. When the same
verified output changes dimensions, scale, transform or cursor mode, release
input, clear the old image, advance the display epoch and send a full frame.
Do not treat an output replacement as a resize. Never poll for new pixels.

**Encoding.** Encode changed tiles as [fast PNG](https://docs.rs/png/0.18.1/png/enum.Compression.html)
when smaller, otherwise packed RGB24 (at most 49,152 bytes per tile). These
are codecs inside `data-xfce-pixel`, not layout properties. Account for
base64 and JSON envelope overhead separately on the text transport.
Validate the decoded dimensions against the fixed tile bounds before decode;
reject overlaps, duplicate tiles, inconsistent counts and an incomplete full
frame. Cap cursor shape at 128×128 RGBA and split oversized records or reject
them before send. Limit messages to 64 KiB guest-to-browser and 4 KiB in reverse,
including headers, and apply the smaller limits of the actual sealed carrier.
Neither FUSE chunks nor fetch reads define SSE event boundaries.

**Presentation.** Stage a full frame offscreen, then swap only after every tile
and `END` have decoded and the attachment is still current. Deltas name the last
presented base. Publish them as a single visual update, not partial rectangles
from different epochs. `PRESENTED` follows painting, not packet arrival. The
first complete paint changes **Connecting** to **Connected**. On a base mismatch
or lag, release control, discard pending changes and request a full image under
a fresh display epoch. Never paint a late decoder callback into a new session.

**Backpressure.** Do not gate layout or status on an idle viewport or a
conversation turn. Enforce the aggregate viewer budget across viewports.
Allow one unpresented frame and at most 512 KiB of uncredited display records,
also capped by the sealed buffer. Return cumulative credit as tiles are decoded,
not only at `END`, so a full frame larger than the window can finish. Reject
credit beyond bytes sent. Coalesce subsequent changes in the dirty bitmap;
never queue a series of stale screenshots. Limit work to 30 update batches/s,
skip empty batches and give release, liveness and revocation priority. Keep
encoding off the TLS executor. If a changed image remains unpresented for 500 ms
during normal interaction, pause input and resynchronize; static screens need
no image traffic. Abort a blocked writer rather than queueing behind it.

## Browser and input behavior (R3–R5)

### One canvas, two backgrounds

`ContainerChat.svelte` keeps its mounted `Session`. In `shell/Desktop.svelte`,
a shell-owned `generated | desktop` selection changes only the contents of the
main canvas. The initial selection is `generated`; `desktop` is the default
and only surface for remote viewing, not a request to start XFCE on page load.

| Layer | Behavior |
|---|---|
| Background | In generated mode render `views.canvas` and the gallery. In desktop mode the Svelte workspace fills the available canvas. Position windows from the live tree; fit their contents without stretching. |
| Floating conversation | Keep the same `ChatDock` and `ChatPanel` mounted above the background. Preserve minimized, normal and maximized sizes, scroll position, conversation, active turn and unsent draft. Changing dock size covers or reveals pixels; it does not resize the guest display or reconnect. |
| Shell controls | Keep the top bar, model/mode picker, navigation and **Desktop / Generated UI** switch reachable. Fullscreen targets the workspace wrapper containing all layers, not the pixel canvas alone. Only visible controls intercept pointer events. |

The trusted `DesktopFrame` renders the XFCE catalog as the background, not
inside a collapsed controls drawer. `DesktopWorkspace`, `DesktopPanel`,
`DesktopWindow` and supported Svelte content render directly from the live
tree. Each `PixelViewport` owns its window's pixel buffers and painting;
there is no shell-wide desktop image or snapshot URL in the tree. Keep the
viewer out of the model-facing registry, gallery and publication. No spec
prop can supply an endpoint, credential, target, input or auto-open flag.

**Switching backgrounds.** Keep the generated spec and gallery selection
separate from the live viewer. While Desktop is visible, `onview` updates the
stored generated view and indicates **New UI available** without replacing the
desktop or moving focus. `oncomplete` handles only the original generated spec.
Choosing **Generated UI** releases input, invalidates the viewer generation,
clears pixels and closes the attachment before showing the latest generated
view. It does not stop the workspace or abort chat. Returning is an explicit
new attachment to the same eligible workspace, with fresh admission, a complete
frame and no input capture. An old callback cannot repaint the new background.
A failed open leaves chat and the return switch usable.

### Input ownership

The shell arbitrates focus before either layer handles an event. On pointer
down, wheel or focus entering chat, the picker, navigation or toolbar, stop
desktop forwarding locally, release pointer capture and reset remote held
state. Deliver the initiating action only to the overlay. During a captured
drag, hit-test against the visible overlays rather than trusting the captured
event target. Crossing into a control cancels the remote drag without clicking
through. Opening chat by keyboard follows the same rule. Returning to the
desktop by closing a panel never recaptures input.

`ChatDock` currently handles Escape at window scope. While desktop control is
active, consume the first Escape solely for release; it must not also minimize
chat. When chat owns focus, its existing shortcuts work normally. Keep visible
focus, accessible names, live status and a keyboard path to the toolbar.

- **Fit** uses `min(viewWidth / frameWidth, viewHeight / frameHeight)`.
  **Actual size** uses one CSS pixel per presented pixel with scrolling.
  Fullscreen changes the wrapper, not guest geometry. Subtract the actual image
  rectangle's left/top from client coordinates; reject outside its half-open
  bounds. Scale to presented pixels and floor without applying device pixel
  ratio again. The adapter maps that epoch's pixels into the X output or the
  matching Wayland logical region using its crop, scale and orientation. If
  the mapping is uncertain, disable control. A drag ending outside resets the
  held button without clicking a margin.
- Start in **View only** or **Control available**. A trusted click on the
  display or Enter on **Take control** requests focus; consume that gesture
  locally. Forward only after the guest confirms a new focus epoch for the live
  frame. Show **Controlling · Esc to release**. Escape is local. Toolbar actions,
  blur, pointer cancellation, tab hiding, lock, resync and disconnect release
  control. Focus return never recaptures it.
- Use [physical key codes](https://developer.mozilla.org/en-US/docs/Web/API/KeyboardEvent/code)
  and the guest keymap, not arbitrary keycodes, clipboard paste or scripts.
  Translate down/up transitions, pointer movement, buttons and bounded wheel
  steps through the selected adapter only (XKB/XTEST or the portal's EIS
  connection). The guest owns repeat. Report unsupported keys locally. Verify
  sealed and native authority, focus, frame, event order, coordinates and held
  state even for a modified client. An asynchronous consent result cannot
  capture focus after the user has left the display.
- Bound each input batch to 32 events. Coalesce only adjacent motion, never
  reorder button or key transitions. On overload release control rather than
  losing a key-up. Ignore duplicate/stale epochs and reset on gaps. No event
  retry across reconnect. The agent owns the held set; a safety release can
  only undo existing presses and remains possible after control revocation.

## Failures, deadlines and privacy (R1–R6)

| Trigger | Required outcome |
|---|---|
| Missing route or wrong origin | Refuse before workspace lookup. No guest content without the admitted route. A loaded client clears its view and offers the existing sign-in flow. |
| Missing view, foreign target, forged handle | Generic **Access denied**. No display discovery, capture or input. |
| Another viewer owns the claim | **Desktop already in use** after authorization. No takeover and no change to the current viewer. |
| Policy Off or at capacity | After authorization, show **Desktop off** or **Desktop busy** respectively. Offer settings only with configure permission; retry only on explicit action. Off and viewer-capacity rejection precede agent activation. If the cold-start budget is exhausted after discovery, release preparation without starting a workspace. |
| Unsupported or ambiguous session, missing capture, consent refused or unreachable | **Desktop unavailable** with a return to chat. Show pending startup or consent only after view authorization. At 30 seconds from Open cancel the attachment, close requests and reconcile any submitted job. No fallback. |
| Missing native input or denied control | **View only** if capture is independently valid. Drop input handles and pending focus. Never emulate approval or ask a different adapter. |
| Cancel or explicit disconnect | Blank immediately, invalidate local callbacks, release held input and close. No automatic reconnect or desktop logout. |
| Silent network failure | Every 2 seconds the guest sends a fresh challenge. `PING` also acknowledges the last valid `PONG`. Each side requires round-trip progress within 8 monotonic seconds, reserving 2 seconds for cleanup. One-way traffic and static pixels cannot keep a dead viewer alive. |
| Revocation or peer close | Fence both directions, purge staged and visible pixels, reset input and terminate. Blank a reachable page within 1 second of notification. A control-only downgrade keeps the image, never the old focus epoch. |
| Restore, reload or reconnect | On `pagehide` close the attachment and clear its tree, status, viewport buffers, cursor, input and pending decodes. Restore blank. Reconnect is an explicit new admission with no resume token. |

Do not persist screen data, thumbnails, input, window titles, browser handles,
X authority, SID1 or payload-derived digests. Disable payload tracing and core
dumps for the capture path. Only bounded lifecycle metadata allowed by policy
may reach receipts or logs. Preserve existing `ReceiptCompleted`/ledger coupling
and Personal exclusions. No per-keystroke calls, chat transcripts or vectors.

## Validation and release boundaries

These are acceptance checks for a future implementation, not measured results.

| Coverage | Evidence required |
|---|---|
| R1, R6 — Rust admission and FUSE integration | Two distinct identities plus a denied principal. Try copied URLs, wrong origin, direct loopback, ordinary unbound calls, swapped mount/route/FD, expired SID1 and replay. No unauthorized start, pixel or input. Inspect redacted tracker proof and private state. |
| R2, R5 — lifecycle and races | Race two opens; cancel before and after job submission, lose a receipt, replace a route with the same lifetime ID and kill the door. Confirm one workspace, no leaked claim, no late teardown and an unsaved editor buffer after reattach. Chat remains responsive during startup and a stalled viewer. |
| R3, R4 — Rust protocol tests and Vitest | Fragmented and oversized records, invalid geometry, corrupt/late tiles, credit exhaustion, sequence gaps, stuck modifier, drag outside image, keyboard escape, fullscreen, zoom and history restore. No incorrect click, partial first paint or input replay. |
| R2.1–2.6 — Gnoppix and session selection | Distinguish installed entries, configured launch and live owner. Prefer the verified session over a different default. Test no configured launch, multiple candidates, inaccessible display and a Wayland session with XWayland. Never install a desktop or switch protocols. |
| R2.6, R3.8, R4.5, R5 — adapter conformance | Cover real X11 and Wayland separately, including capture-only, denied or delayed consent, fractional scaling, rotation, embedded versus metadata cursor, output loss, reused node IDs, revoked input and a dead portal. Require fresh paint and correct mapping without stale input on either backend. |
| R3.5–3.7, R4 — workspace integration | Open Desktop without a URL or tab change. Exercise all dock sizes, picker, navigation, fullscreen, Escape and a drag into chat. Type a draft while a new generated view arrives. No remote input leaks or focus theft. Switch to that view and back: same draft and unsaved guest work, new viewer, fresh frame, input released. A model-authored or gallery spec cannot mount or save the viewer. |
| R4, R5 — real guest and Chrome | Lock and unlock, remove control then view during a held drag, stop the agent, detach the mount and cut traffic on a static screen. Confirm release, no newly admitted output after invalidation, blank within 1 second of notification and both ends cleaned up within 10 seconds of transport loss. |
| R3 — responsiveness | At 1920×1080, ≤40 ms RTT and ≥20 Mbit/s, measure Open to first complete paint for 20 warm opens (≥19 within 3 s). Measure 100 physical key-to-screen changes with an external timing reference, p95 ≤200 ms. Cold start completes or reports a recoverable failure within 30 s. Record timings, not content. |
| R7 — power policy | Provision both modes, replay provisioning after a later change, open while disabling, cancel and confirm with stale and current generations. Verify orderly exit, truthful pending state, no automatic restart or lost chat, and no changes to grants, boot defaults or files. |
| R8 — capacity | Use low fixture ceilings. Exhaust each resource separately, race the final slot, detach a viewer without ending its applications, interrupt shutdown and restart accounting. Confirm bounded refusal, continued chat and cleanup, no oversubscription or double release. |

At 20 Mbit/s a worst-case RGB24 full frame is 6,220,800 bytes, roughly 2.49 s
on the wire before overhead. The 3 s target is tight: pipeline capture, transfer
and decode, and measure a high-entropy screen as well as a normal editor. A
failed budget is a design finding, not grounds to mark a partial frame connected.

**Compatibility and rollout.** The sealed contract and binding/guard semantics
must agree across bridge, mount, guest agent and door before the pinned UI can
offer Desktop. Guest image work and catalog work can proceed independently once
those interfaces are accepted. UI and agent must agree on protocol version.
Mixed versions leave chat working and Desktop unavailable. Disabling Desktop
refuses new opens and drains viewer guards without deleting workspaces or
changing login routes. No guest seed is modified in place.

**Approval boundary.** Proposed integration dependencies include `x11rb`,
PipeWire, libei and `png`. Keep adapter dependencies isolated so an absent
Wayland runtime cannot prevent X11 viewing or chat startup, and vice versa.
Guest packaging, dependency changes and the mounted guard require review.
No replacement desktop, live grants, new identities, seal, restart or release
are authorized here.
