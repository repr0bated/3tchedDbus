# Design — Browser Desktop — V1

**Status:** Approved 2026-12-17, including the chatbot background canvas.
The [implementation tasks](tasks.md) follow the [requirements](requirements.md)
and this design. Approval does not install a service, change grants or authorize
a release.

## Decision

**Desktop is a background mode of the existing chatbot workspace.** Selecting
**Open desktop** replaces the generated UI on the canvas with a live XFCE
display. The same floating chat, model picker and navigation stay above it.
There is no separate desktop page, window or tab.

Run one private XFCE workspace per human identity container. The browser
attaches over the authenticated route that already serves the guest UI. Only
one viewer may attach. It starts with keyboard and pointer released; control
requires both permission and a deliberate user action.

The workspace and the viewer have different owners. The guest owns the X server,
XFCE and applications. A short tracked operation opens a revocable viewer. Closing
the viewer releases input and capture, **not** the desktop. No screen snapshots,
application replay or desktop password are needed to resume unsaved work.

### Why this design

| Choice | Reason and tradeoff |
|---|---|
| Same-origin secure WebSocket inside the guest UI door | The existing carrier transports opaque TCP/TLS and the door supports HTTP upgrades. No new listener, ICE, TURN or third-party rendezvous. TCP head-of-line blocking requires bounded queues and explicit flow control. |
| Xvfb with XFCE, one 1920×1080 display | A memory-backed X server works without a physical seat, GPU or host input devices. It adds a guest package beyond the [optional XFCE image](../../../deploy/workspace-desktop/README.md). Client resizing scales the view, not the workspace. |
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
        A[Desktop agent]
        X[Xvfb and XFCE applications]
    end
    B <-->|WSS| R
    R <-->|opaque TLS| F
    F <-->|mounted stream| D
    D -->|carrier-bound mounted call| T
    T -->|scoped authority via mount| A
    D <-->|private guest data channel| A
    A <-->|pixels and authorized input| X
```

The host forwards ciphertext. It decides who may own the attachment, not what
the user sees or types. Only the guest terminates browser TLS. The application
never opens a WireGuard tunnel, accepts an SID1 from JavaScript or maps an
address, host name or request field to an identity.

### Existing code versus proposed changes

| Boundary | Existing source | V1 change |
|---|---|---|
| Login and route | [Route adapter](../../../crates/op-grpc-bridge/src/bin/op-browser-route-adapter.rs), [login owner](../../../crates/op-grpc-bridge/src/browser_login_owner.rs), [SID1 checks](../../../crates/op-grpc-bridge/src/sid1_checks.rs), [generation registry](../../../crates/op-grpc-bridge/src/browser_route_generation.rs) | Reuse unchanged. The committed human binding and current login generation are both required; a lifetime session ID alone is insufficient. |
| Browser carrier | [Sealed declaration](../../../crates/op-plugins/src/state_plugins/browser_carrier.rs), [runtime FUSE owner](../../../crates/op-grpc-bridge/src/runtime_fuse.rs) | Retain `browser_carrier.browser_tls` and its own capability. Bind a desktop call to the actual accepted stream, not just a mount for the same identity. |
| Guest web app | [TLS transport](../../../crates/op-grpc-bridge/src/tls_door.rs), [door](../../../crates/op-grpc-bridge/src/container_ui_door.rs), [SPA route list](../../../crates/op-grpc-bridge/src/container_ui.rs) | Keep the current SPA routes. Add only the restricted WebSocket upgrade to the guest door. Carry positive stream provenance, connection permit and shutdown signal through the upgrade. |
| Operations | [Mounted calls](../../../crates/_3tched-fs/src/mounted.rs), [FUSE handles](../../../crates/_3tched-fs/src/fuse_fs.rs), [Runtime](../../../crates/op-grpc-bridge/src/runtime.rs) | Add one sealed `browser_desktop` plugin, its tracked native owner and a descriptor-bound authorization guard. No new gRPC service or identity endpoint. |
| UI | [Pinned 3tched.com source](../../../vendor/3tched-ui/source.pin.json), [Golden selector](../../../deploy/lib/golden/ui-stage.sh) | Use the `src/container-chat/` SvelteKit app, its json-render catalog and `canvas/registry/`. No change to the historical vendored app. |
| Guest workspace | [Offline image preparation](../../../deploy/workspace-desktop/install-xfce.sh) | A desktop-enabled guest adds fixed, on-demand units, Xvfb and the display agent. Keep text boot, disabled display managers and chat-only guests. |

The mounted TLS stream, a generic method call and an active desktop are **not**
interchangeable. Today the TLS service also accepts loopback connections, and
`accept_duplex` does not furnish a desktop authorization guard. Both gaps must
be closed before enabling Desktop. A mount without that support fails closed;
there is no legacy SNI, alias-port or host-display fallback.

## Connection and admission (R1, R2, R6)

### Browser entry

The existing workspace loads normally without claiming a viewer or starting
XFCE. **Open desktop** is a trusted shell action, not a navigation link. It
selects the desktop background in the current `ChatCanvas` and opens the
same-origin WebSocket at `/api/desktop` with subprotocol `3tched.desktop.v1`.
This path is a transport upgrade only, never a document. The URL has no
parameters. No subprotocol token contains a credential. Only the user's
**Open desktop** or **Reconnect** action can attach. A generated spec, saved
gallery entry, chat message or restored browser state cannot trigger it.

The guest door requires an HTTP/1.1 WebSocket upgrade on a live **mounted** TLS
connection. The accept branch supplies a private request extension retaining
that stream's handle. Do not infer this from missing TCP metadata. Reject direct
loopback upgrades, missing or multiple origins, `null`, mismatched authority,
foreign origins, query strings, identity headers and unsupported subprotocols.
Match the canonical HTTPS origin including effective port against the exact
provisioned guest UI origin, not a wildcard certificate or a reflected Host.
If that trusted value is absent, Desktop is unavailable. Use the existing
one-setting-per-file convention for any required origin setting.

Protect every SPA document that can host the workspace with
`frame-ancestors 'none'`, same-origin scripts and a `connect-src` that permits
the existing same-origin UI traffic and the matching WSS origin. Switching
canvas modes does not load a new document or change its security policy.
Use `no-store` for sensitive responses. Disable WebSocket compression and
retain the TLS permit until the upgraded socket is closed. An upgrade is only
a transport: no pixel, input or workspace metadata is available yet.

### Sealed contract

Proposed names below belong in one `PluginSchema` in
`crates/op-plugins/src/state_plugins/browser_desktop.rs`, registered through
`default_registry::PluginReg`. Generate catalog, operation declarations and
capability metadata from it. These are **not** existing grants.

| Contract | Meaning |
|---|---|
| `browser_desktop.open({})` | A mutation requiring `cap.desktop.view@v1`. Reject unknown fields. The backend reserves a single viewer and prepares a guest attachment, not a persistent access token. |
| `cap.desktop.start@v1` | Additional authority to request startup **only** when no eligible session exists. Never implied by view. |
| `cap.desktop.control@v1` | Additional authority for an input channel on this viewer. Never implies view, start or keyboard capture. |
| Completed result | `disposition: existing \| start_accepted`, `access: view \| control_available`. Correlation comes from the regular receipt. No PID, display selector, secret or reusable handle. |

All three checks use the same verified caller and sealed declarations. Exclude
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
   mounts refuse before effects. Keep the carrier binding across the upgrade.
4. The door passes the bound guard and one end of a bounded, guest-only Unix
   socket pair to the fixed desktop agent by authenticated D-Bus FD passing.
   D-Bus policy admits only the packaged door service; the agent verifies the
   guard against its own mounted instance and pins the unique bus peer. The
   other socket end stays with the door. No path, command, UID, arbitrary FD
   destination or transport address comes from the web request.
5. With the agent waiting on the guard, execute the empty-argument call on
   the normal FD. Service guard notifications independently of the blocking
   call and `fsync`, including during cancellation. Dropping the carrier,
   losing the agent peer or failing to confirm the receipt invalidates the
   attachment even if another process retained a descriptor copy.

The guard transfers **less** authority than the call: no method dispatch,
credential reads or general access to the carrier. Its preparation exchange
contains only typed outcomes (`existing`, `start_accepted`, `unavailable`,
`denied`); media and input never cross that exchange. The actual operation
receipt remains readable only by the door. Mount support must enforce those
rights on the handles it hands out, not rely on cooperative use of a raw FD.

### Tracked handoff, not a session-long call

```mermaid
sequenceDiagram
    participant UI as Browser
    participant Door as Guest door
    participant RT as Runtime / tracker
    participant Agent as Guest agent
    UI->>Door: Explicit Open, WSS upgrade
    Door->>RT: Bound 3tchedFS open({})
    RT->>RT: Revalidate, commit Running, claim viewer
    RT-->>Agent: Prepare on operation guard, start allowed or not
    Agent->>Agent: Check workspace or submit fixed start job
    Agent-->>RT: Existing or start accepted
    RT->>RT: Commit receipt and release execution gate
    RT-->>Door: Mounted receipt
    Door->>RT: Confirm matched receipt on same binding
    RT-->>Agent: Activate guard if still authorized
    Agent-->>Door: Ready, full frame and cursor
    Door-->>UI: Fresh full frame
    UI-->>Door: Presented, input still released
```

`Runtime::call` owns the operation. The agent may only prepare native effects
after `call_owned` commits `Running`. Claim the workspace slot atomically **before**
asking the guest to start anything. The agent checks readiness or submits the
start job and returns its acceptance; it does not wait for the desktop to paint.
Bound the preparation exchange to two seconds inside the execution gate. A
missing answer after submission is an uncertain outcome, never a safe retry.

`ExecutionAdmission` serializes root operations. Never retain its guard during
XFCE startup, encoding, socket I/O or the user's session. Follow the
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

## Workspace ownership (R2, R5)

Use a fixed guest service group for a dedicated non-root desktop user. The
agent requests only that group's startup via the [guest service manager's
D-Bus interface](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html).
No host service operation, shell, `Command::new`, arbitrary exec, greeter or
password login. The image defines the executable paths, account, home, display
and session bus; the request defines none of them. The agent runs separately
from untrusted desktop applications and has no general unit-management rights.

- Start [Xvfb](https://manpages.debian.org/trixie/xvfb/Xvfb.1.en.html) with one
  1920×1080×24 memory-backed screen, no TCP, no disk framebuffer or host socket
  mounts. Use [X authorization](https://www.x.org/releases/current/doc/man/man7/Xsecurity.7.xhtml)
  with a fresh private per-workspace cookie, never `-ac`. Keep the guest-only
  authorization file under `/etc/op-dbus/secrets/` with access restricted to
  its consumers. Rotate it when the workspace instance changes, not on reconnect.
- Start XFCE on that display with a private session bus and the user's existing
  home. Disable compositing for the initial software display. Prove the assigned
  UID, unit invocation, X peer, display geometry, extension availability and
  window manager readiness. Do not search for the first display or trust an
  inherited `DISPLAY`. Watch service, X connection and lock-state changes.
- Existing ready or locked session: reuse exactly that instance. Show only the
  genuine lock surface when locked, never cached pre-lock pixels. On lock or
  unlock reset input and require a new full frame. Do not dismiss a lock or
  supply credentials. Ambiguous ownership or lock state fails closed.
- A single start job belongs to the workspace, not a tab. Keep its identity
  through cancellation and late completion. A cancelled viewer never becomes
  active later. A later authorized open can observe the same job; it cannot
  submit a duplicate. Stop only failed, unready resources proven to belong to
  that job. Never kill a ready workspace as viewer cleanup.

The workspace unit is **not** a child of the door or viewer. A door crash drops
capture and input while applications continue. Guest shutdown, explicit desktop
logout or existing workspace policy can end them. There is no promise of RAM
persistence across a guest restart. A missing desktop package does not affect chat.

## State and revocation model (R1, R4–R6)

| Record | Owner and lifetime | Contents |
|---|---|---|
| Workspace | Guest service manager, until workspace exit | Fixed user, unit invocation, X peer and readiness. One instance per guest; no lookup by client ID. |
| Viewer claim | Runtime, until release or invalidation | Slot keyed by stable identity workspace, not tab or login generation. Value pins operation ID, route generation, native binding, mount and schema pins. Compare-and-remove only the matching claim. |
| Guard | Runtime and mounted FD, at most one attachment | Revocation wake, current view/control mask and monotonic authority revision. No bearer credential. A new login cannot adopt it. |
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
free root execution slot. If the agent dies while holding keys, the supervised
replacement reconciles the dedicated X display's key/button state before any
new viewer. If safe reset cannot be confirmed, quarantine the attachment rather
than redirecting cleanup to a new display. Already delivered pixels cannot be
recalled; the client blanks on invalidation or transport loss.

## Display transport (R3, R5)

Use [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html) binary messages.
One message is one record; the browser never supplies a plugin name or native
command. Version 1 uses a fixed header (kind, display epoch, sequence and body
length), unsigned network-order integers, and typed bodies. Reject unknown
kinds, wrong direction, inconsistent lengths, invalid ordering and overflow
before allocating or applying data. Sequence numbers are per direction and
connection; close before wrap. Epochs are counters, not identity credentials.

| Direction | Records and meaning |
|---|---|
| Guest → tab | `STATE` (starting, ready, view-only, interrupted or terminal reason), `BEGIN` (frame, base, size, full/partial, tile count), `TILE` (grid position, dimensions, encoding, pixels), `END` (frame), `CURSOR` (position, hotspot and optional shape), `FOCUS` (accepted/released, epoch), `PING` (challenge). |
| Tab → guest | `CREDIT` (cumulative bytes consumed), `PRESENTED` (complete frame displayed), `RESYNC`, `FOCUS_REQUEST`, `RELEASE`, `INPUT` (focus epoch, displayed frame, ordered events), `PONG` (challenge), `DISCONNECT`. |

**Capture.** Use a dedicated guest X connection via [x11rb](https://docs.rs/x11rb/latest/x11rb/protocol/index.html).
Subscribe to [DAMAGE](https://www.x.org/releases/current/doc/damageproto/damageproto.txt)
before the first read. Accumulate changed areas into a 15×9 bitmap of 128-pixel
tiles, clipping the last row to 56 pixels. Subtract the pending region before
reading so concurrent changes remain dirty. Batch adjacent X reads and respect
server stride, depth, masks and byte order. Track pointer motion independently
of damage and use XFixes for cursor shape. Draw a separate cursor overlay;
never bake an old cursor into a tile. No continuous screen polling.

**Encoding.** Encode changed tiles as [fast PNG](https://docs.rs/png/0.18.1/png/enum.Compression.html)
when smaller, otherwise packed RGB24 (at most 49,152 bytes per tile). No base64.
Validate the decoded dimensions against the fixed tile bounds before decode;
reject overlaps, duplicate tiles, inconsistent counts and an incomplete full
frame. Cap cursor shape at 128×128 RGBA and split oversized records or reject
them before send. Limit messages to 64 KiB guest-to-browser and 4 KiB in reverse,
including headers, and apply the smaller limits of the actual sealed carrier.
FUSE chunks are byte-stream fragments, not WebSocket message boundaries.

**Presentation.** Stage a full frame offscreen, then swap only after every tile
and `END` have decoded and the attachment is still current. Deltas name the last
presented base. Publish them as a single visual update, not partial rectangles
from different epochs. `PRESENTED` follows painting, not packet arrival. The
first complete paint changes **Connecting** to **Connected**. On a base mismatch
or lag, release control, discard pending changes and request a full image under
a fresh display epoch. Never paint a late decoder callback into a new session.

**Backpressure.** [Browser WebSocket has no receive backpressure](https://developer.mozilla.org/en-US/docs/Web/API/WebSocket).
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

`ContainerChat.svelte` keeps its mounted `Session`. In `shell/ChatCanvas.svelte`,
a shell-owned `generated | desktop` selection changes only the contents of the
main canvas. The initial selection is `generated`; `desktop` is the default
and only surface for remote viewing, not a request to start XFCE on page load.

| Layer | Behavior |
|---|---|
| Background | In generated mode render the existing `views.canvas` and gallery. In desktop mode replace that column with a full-width, viewport-height display area below the top bar and above any navigation row. Remove the gallery padding, dotted background and 72rem width cap for this mode only. Fit the image without stretching. |
| Floating conversation | Keep the same `ChatDock` and `ChatPanel` mounted above the background. Preserve minimized, normal and maximized sizes, scroll position, conversation, active turn and unsent draft. Changing dock size covers or reveals pixels; it does not resize XFCE or reconnect. |
| Shell controls | Keep the top bar, model/mode picker, navigation and **Desktop / Generated UI** switch reachable. Fullscreen targets the workspace wrapper containing all layers, not the pixel canvas alone. Only visible controls intercept pointer events. |

Register `DesktopSurface` and its controls in the shell's json-render catalog
and Svelte registry. Render a fixed, shell-authored spec through the same
json-render mechanism as the canvas. Keep it out of the model-facing component
set, gallery preview, candidate saving and publication. Enforce that separation
at render time, not just in the model prompt. No spec prop can supply a socket
URL, credential, target, input event or connect-on-mount flag. The component
owns the socket, render buffers, handlers and disposal; pixels never enter a
spec, chat message, gallery record or model context.

**Switching backgrounds.** Keep the generated spec and gallery selection
separate from the live viewer. While Desktop is visible, `onview` updates the
stored generated view and indicates **New UI available** without replacing the
desktop or moving focus. `oncomplete` handles only the original generated spec.
Choosing **Generated UI** releases input, invalidates the viewer generation,
clears pixels and closes the attachment before showing the latest generated
view. It does not stop XFCE or abort chat. Returning to Desktop is an explicit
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

- **Fit** uses `min(viewWidth / 1920, viewHeight / 1080)`. **Actual size** uses
  one CSS pixel per source pixel with scrolling. Fullscreen changes the wrapper,
  not guest geometry. For a pointer at `(clientX, clientY)`, subtract the actual
  image rectangle's left/top, reject points outside its half-open bounds, then
  multiply by the source-to-rendered ratios and floor. Do not multiply CSS
  coordinates by device pixel ratio a second time. Ending a drag outside the
  image resets the held button without clicking a margin.
- Start in **View only** or **Control available**. A trusted click on the
  display or Enter on **Take control** requests focus; consume that gesture
  locally. Forward only after the guest confirms a new focus epoch for the live
  frame. Show **Controlling · Esc to release**. Escape is local. Toolbar actions,
  blur, pointer cancellation, tab hiding, lock, resync and disconnect release
  control. Focus return never recaptures it.
- Use [physical key codes](https://developer.mozilla.org/en-US/docs/Web/API/KeyboardEvent/code)
  and the guest XKB layout, not arbitrary keycodes, clipboard paste or injected
  scripts. Translate validated down/up transitions, pointer movement, buttons
  and bounded wheel steps through [XTEST](https://www.x.org/releases/current/doc/libXtst/xtestlib.html)
  on this display only. Let one side, the guest, own repeat. Report unsupported
  keys locally. The guest agent checks control, current focus and frame, event
  order, coordinates and button/key state even for a modified client.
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
| Missing guest support or failed start | **Desktop unavailable**, return to app. Show starting progress from guest job events. At 30 seconds from Open, cancel the attachment and reconcile any submitted job. |
| Cancel or explicit disconnect | Blank immediately, invalidate local callbacks, release held input and close. No automatic reconnect or desktop logout. |
| Silent network failure | Every 2 seconds the guest sends a fresh challenge. `PING` also acknowledges the last valid `PONG`. Each side requires round-trip progress within 8 monotonic seconds, reserving 2 seconds for cleanup. One-way traffic and static pixels cannot keep a dead viewer alive. |
| Revocation or peer close | Fence both directions, purge staged and visible pixels, reset input and terminate. Blank a reachable page within 1 second of notification. A control-only downgrade keeps the image, never the old focus epoch. |
| Restore, reload or reconnect | On [pagehide](https://developer.mozilla.org/en-US/docs/Web/API/WebSockets_API/Writing_WebSocket_client_applications#working_with_the_bfcache) close and erase both canvases, cursor and pending decodes. Restore blank. Reconnect is an explicit new admission with no resume token. |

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
| R3.5–3.7, R4 — workspace integration | Open Desktop without a URL or tab change. Exercise all dock sizes, picker, navigation, fullscreen, Escape and a drag into chat. Type a draft while a new generated view arrives. No remote input leaks or focus theft. Switch to that view and back: same draft and unsaved XFCE work, new viewer, fresh frame, input released. A model-authored or gallery spec cannot mount or save the viewer. |
| R4, R5 — real guest and Chrome | Lock and unlock, remove control then view during a held drag, stop the agent, detach the mount and cut traffic on a static screen. Confirm release, no newly admitted output after invalidation, blank within 1 second of notification and both ends cleaned up within 10 seconds of transport loss. |
| R3 — responsiveness | At 1920×1080, ≤40 ms RTT and ≥20 Mbit/s, measure Open to first complete paint for 20 warm opens (≥19 within 3 s). Measure 100 physical key-to-screen changes with an external timing reference, p95 ≤200 ms. Cold start completes or reports a recoverable failure within 30 s. Record timings, not content. |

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

**Approval boundary.** This design proposes Xvfb, `x11rb`, use of the locked
`png` library, guest service packaging and the mounted guard extension. Dependency
and image changes need owner approval before adoption. No live grants, new
identities, catalog seal, service restart or release are authorized here.
