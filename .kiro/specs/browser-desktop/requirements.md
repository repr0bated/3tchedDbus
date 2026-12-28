# Requirements — Browser Desktop — V1

**Status:** Approved 2026-12-17. Spec ID: `browser-desktop`.
This revision supersedes the XFCE-only assumption in the unshipped V1.
It does not grant access, change a running identity or authorize deployment.

## Objective

As a user with an existing WireGuard-bound sealed identity, I want to open
**Desktop** in my browser, see my actual Linux workspace and use its applications
without a second sign-in, a browser extension or a remote desktop client.

The reference is the experience of Chrome Remote Desktop, not its service. A user
opens an editor, types a line, disconnects, and opens Desktop again. If the same
workspace is still running and access is still allowed, the unsaved line is there.
A different identity cannot see the editor, even with a copy of the page URL.

### Chat UI and conversation are different scopes

The **chat UI** is the whole workspace, including the desktop background,
navigation, picker and floating conversation. The **conversation** is the
user/assistant exchange, its transcript and the context sent to a model.
Rendering live data behind the conversation does not add it to the conversation.

The 2026-12-28 separation applies to **streaming into the chatbot UI** only.
It does not change the standalone desktop client, the guest display protocol,
grants or the lifetime of applications in the guest.

## V1 scope

- **First target:** the desktop already installed in the user's Gnoppix
  identity container. Use one private graphical session, not the host console,
  host Chrome Remote Desktop session, chatbot container or a selectable machine.
- **Compatibility:** support native X11 and Wayland sessions through their
  display protocols. The desktop environment is not a selection key. A package,
  distribution name or ISO edition is not evidence of a running session.
- **Interaction:** one viewer at a time, in the existing chatbot workspace tab.
  The desktop fills the canvas behind the floating chat. Live viewing and
  separately authorized keyboard and pointer control are supported. Current
  desktop Chrome/Chromium is the V1 acceptance browser.
- **Mode:** choose **Off (no graphics)** or **On demand** when provisioning a
  human container. Default new containers to Off. Allow an authorized owner
  to change the setting later without replacing the container.
- **Lifetime:** disconnect ends the viewer, not applications. **Turn off
  Desktop** is different: it disables graphics and requests an orderly end
  to the managed desktop, with confirmation when work could be lost.

## Existing contract and scope

This adds an optional application behind the existing browser door. It does not
replace the door with screen sharing. [Container chat, Requirement 4](../container-chat/requirements.md)
still renders in the browser without running a desktop. Opening chat, logging in
or loading a page in the background must not start a graphical session.

The source baseline is `dev` at `108c85d`, not a claim about a live installation:

- The [route adapter](../../../crates/op-grpc-bridge/src/bin/op-browser-route-adapter.rs)
  and [login owner](../../../crates/op-grpc-bridge/src/browser_login_owner.rs)
  carry an already-admitted login. [SID1 checks](../../../crates/op-grpc-bridge/src/sid1_checks.rs)
  tie the sealed principal and session to the WireGuard public key and committed
  record. A WireGuard connection alone is not desktop authorization.
- [Route admission](../../../crates/op-grpc-bridge/src/runtime_fuse.rs) binds a
  login generation to the exact running container. The [guest UI door](../../../crates/op-grpc-bridge/src/container_ui_door.rs)
  accepts `browser_carrier.browser_tls` through 3tchedFS and terminates TLS in
  the guest. The superseded browser handoff design does not select desktops.
  Permission to open the opaque carrier does **not** permit viewing or input.
- [Systemd seed preparation](../../../deploy/seed/make-systemd-seed.sh) retains
  the guest filesystem and selects text boot. **Owner-reported Gnoppix fixture,
  not defaults or live verification:** `gnoppix` (UID `1000`) runs `xfce4-session`
  on Xorg via guest Chrome Remote Desktop. `chrome-remote-desktop@gnoppix.service`
  is enabled and active; LightDM is masked. This is unrelated to the
  [host CRD launcher](../../../deploy/chrome-remote-desktop/README.md). Do not
  install a second desktop or infer the guest setup from the
  [optional XFCE installer](../../../deploy/workspace-desktop/install-xfce.sh).
  The report establishes neither native access nor authority to manage the service.
- **Delta 2026-12-17 (supersedes the CRD part of the fixture above).** CRD was retired on the guest at 16:35Z (one-use `identity_sled.retire_gnoppix_crd`, operation `f5d38dfb-eac1-4c9f-a6a2-b86b37b5fc57`, outcome completed, ledger events 10194–10196): the unit is stopped, disabled and removed.
  Checked read-only on the guest afterwards: no logind session, no Xorg, Xvfb or
  Wayland compositor running, default target `multi-user.target`, LightDM and
  `display-manager.service` masked, no lingering user and no enabled unit that
  starts a graphical session. Installed session entries remain (`xfce.desktop`,
  `xfce-wayland.desktop`, `lightdm-xsession.desktop`; `xserver-xorg-core`, `xvfb`).
  The package is left as `deinstall ok config-files`, so
  `/etc/chrome-remote-desktop-session` and `~gnoppix/.config/chrome-remote-desktop`
  still exist; they are leftovers, **not** evidence of a session or a launch path.
  There is no live session for task 12's resolver to bind to: **Open desktop**
  now needs the [owner-approved on-demand cold start](#approval-record) (task 14).
At Jeremy's ask, `cap.desktop.start@v1` (17:55Z) and `cap.desktop.view@v1` (17:56Z) were granted to the Gnoppix principal `43eb4baa…` (`gnoppix-evaluation-wg`); `cap.desktop.control@v1` and `cap.desktop.configure@v1` are not granted. They start nothing yet: an open binds only to a live guest agent and a start happens only when that agent asks for one, so runtime start authorization takes effect only once tasks 13–14 implement the restricted guest agent and launch path.
  **Gnoppix launch session (settled):** Jeremy chose XFCE on Xorg
  (`xfce.desktop` → `startxfce4`), the only installed session offered to him.
  `xfce-wayland.desktop` has no
  Wayland compositor (`labwc`, `wayfire`) to run under, and
  `lightdm-xsession.desktop` only runs the default session. This is task 14's
  fixed existing launch target; it is not chosen again per open.

## Requirements and acceptance criteria

### 1. Use the existing identity exactly once

**User story:** I can open my workspace without supplying credentials or choosing a target.

1.1 WHEN I select **Open desktop** from the admitted application, the service
SHALL use the existing login's WireGuard-bound `SealedId` (SID1), current route
and container-bound mount. It SHALL NOT ask for a Google account, desktop PIN,
password, private key or pasted token, or mint a new identity.

1.2 BEFORE every attachment or reattachment, the service SHALL require the
current authorized human principal, active and anchored session, valid transport
scope and expiry, matching committed SID1, current login generation and exact
live container binding. Missing, ambiguous, expired, revoked or mismatched
state SHALL deny access before starting a desktop, sending a frame or accepting input.

1.3 The browser SHALL NOT receive the WireGuard private key or SID1. A URL,
caller-supplied identity header, address, port, display number, cookie or saved
connection handle SHALL NOT select a desktop or substitute for admission.
Cross-origin attachment, embedded third-party viewers and unsolicited input
SHALL be rejected, even when the browser has a valid login.

1.4 IF no authorized route exists, no guest content SHALL be served. If an
already-loaded page loses admission, it SHALL clear the desktop and direct the
user back to the existing sign-in flow without identifying any other workspace.

### 2. Open only my workspace

**User story:** I can return to my work without accidentally launching another session.

2.1 WHEN I explicitly open Desktop with view permission, the service SHALL
prefer the existing eligible session for my bound guest user. ONLY IF no
session exists and I have start permission MAY it request the guest's one
preconfigured launch of its installed desktop. It SHALL NOT boot the guest,
install or replace software, change the default session or provision a user.

2.2 Any start SHALL run as the designated non-root guest desktop user, without
enabling a display manager at boot, automatic OS login or host device access.
A locked session SHALL remain locked; access to Desktop SHALL NOT bypass the
workspace's own lock policy.

2.3 IF the workspace is not configured, its ownership cannot be proved, or
startup fails, the service SHALL leave other sessions untouched and offer no
host or alternate display. An authorized viewer SHALL see **Desktop unavailable**
and a way back. A denial SHALL NOT reveal whether a target exists.

2.4 WHEN two opens race, at most one desktop and one viewer SHALL be acquired.
A second tab SHALL receive **Desktop already in use** without pixels or input
rights. A cancelled or timed-out open SHALL release its claim and discard late
results; it SHALL NOT close a previously running desktop or a newer attachment.

2.5 The service SHALL distinguish installed sessions, the configured start
target and the verified live session. It SHALL choose the adapter from the
live session's native display protocol, not the desktop brand, process name
alone or browser arguments. A running Wayland desktop with XWayland SHALL
use Wayland, not an X11 subset. Ambiguous, unsupported or inaccessible live
sessions SHALL NOT cause a different session or protocol to be started.

2.6 V1 SHALL support one authorized full desktop output on native X11 and
one on compatible Wayland compositors. It SHALL respect the guest's own
screen-sharing permissions and consent. Where capture cannot be approved,
including an unreachable prompt in a headless guest, the viewer SHALL fail
closed within the opening deadline. It SHALL NOT dismiss prompts, bypass
the compositor or offer a substitute desktop.

### 3. Display a live desktop in the browser

**User story:** I can use a real application window, not a screenshot or a simulated desktop.

3.1 The viewer SHALL distinguish connecting, starting, connected, interrupted,
denied, unavailable and disconnected states. It SHALL report connected only
after rendering a complete current frame. The user can cancel while waiting.
An unchanged screen is not by itself a lost connection.

3.2 WHILE attached, the viewer SHALL display live changes, including pointer
position, text edits, menus and moving windows, without page reloads. A resize,
browser zoom or fullscreen change SHALL preserve aspect ratio and map input to
the displayed pixels. Blank margins SHALL NOT generate desktop clicks.

3.3 The viewer SHALL provide fit-to-window, actual-size, fullscreen/exit,
release-control and disconnect actions. Controls SHALL remain keyboard reachable,
show focus and announce status changes without relying on color. Browser or OS
reserved shortcuts SHALL not be promised to the guest.

3.4 On a slow connection, the viewer SHALL prefer a fresh, decodable image to
replaying obsolete frames. Buffers SHALL be bounded against the sealed stream
limits. If the display can no longer be trusted as current, input SHALL pause
until resynchronized. A stalled viewer SHALL NOT block chat or another identity.

3.5 WHEN I choose **Open desktop**, the guest desktop SHALL fill the current
workspace canvas in place of generated UI. No new page, tab or window SHALL
open. The floating chat, model picker and navigation SHALL remain usable
above the desktop, including in fullscreen. Changing chat size SHALL NOT
restart the session or change its native resolution.

3.6 WHEN I interact with chat or another overlay, desktop control SHALL be
released before that interaction. Clicking, typing, scrolling or dragging on
an overlay SHALL NOT pass through to the guest. Closing or minimizing an
overlay SHALL NOT recapture input.

3.7 WHEN I switch back to generated UI, the viewer SHALL detach without
terminating the workspace or resetting the conversation. Returning to Desktop
SHALL recheck access and present a fresh frame with input released. An incoming
chat rendering SHALL NOT replace a live desktop without my choice.

3.8 WHEN the same verified output changes size, orientation or scale, the
viewer SHALL stop forwarding input, discard obsolete pixels and synchronize
a complete new frame before control can be requested again. Pointer mapping
SHALL match the presented image even when compositor and pixel units differ.

3.9 WHILE streaming XFCE to the chatbot, Svelte and json-render SHALL render
the workspace, panel, windows, geometry and supported controls as the primary
desktop. Only a window's graphical content belongs in its `PixelViewport`.
A full-screen screenshot with the component tree hidden in a controls drawer
SHALL NOT satisfy this requirement.

3.10 The admitted guest SHALL push four independently validated AI SDK data
parts over the existing `/api/chat` desktop stream, independently of any
model turn. IDs reconcile **within the live attachment**, not in conversation
`message.parts`.

| Part | Lifetime | Content |
|---|---|---|
| `data-xfce-tree` | Replace `desktop-root` in place | Revisioned json-render layout and stable window/viewport references, without pixel bytes |
| `data-xfce-patch` | Transient, no reconciliation ID | Ordered RFC 6902 changes against a known layout revision, including geometry and live component state |
| `data-xfce-pixel` | Transient, no reconciliation ID | Bounded changed tiles for one identified window and viewport, with frame and base information |
| `data-xfce-status` | Replace by subsystem ID | Readiness, focus, interruption and scoped errors, never a grant |

3.11 WHEN a tree or viewport loses its base, the viewer SHALL reject stale
updates and obtain a fresh baseline before applying dependent changes. A
static window SHALL NOT block layout, status or other windows. A presentation
acknowledgement means a complete update was painted, not that a model replied
or a user approved an action.

### 4. Control requires more than seeing the screen

**User story:** I know when my keyboard and mouse belong to the remote workspace.

4.1 Viewing, starting a session and injecting input SHALL be separately
authorized by sealed policy. View-only users SHALL see **View only**. The guest
SHALL reject input from a viewer without control permission even if the viewer
bypasses the UI. Control alone SHALL NOT confer view or start permission.

4.2 WHEN I deliberately focus the live display with control permission, I can
move, click, double-click, right-click, drag, scroll, type text and use modifier
keys. Only the focused display SHALL receive those events. The app SHALL show
when control is active and how to release it without a mouse.

4.3 ON focus loss, tab hiding, control release, interruption or termination,
remote held keys and buttons SHALL be released or reset by the session owner.
The browser SHALL stop forwarding input. No queued keystroke or click may be
replayed after reconnect. Regaining focus alone SHALL NOT resume capture.

4.4 Malformed, out-of-bounds, duplicate or stale input SHALL have no effect.
Input SHALL be confined to the admitted guest session, never a host input
device, shell command interface or another user's display.

4.5 Control SHALL require both sealed control permission and the selected
adapter's effective keyboard and pointer access. IF input is missing, denied
or withdrawn but independently authorized capture remains safe, the viewer
SHALL remain **View only**. Native permission alone never grants control.
Changing protocol or input provider to evade a refusal is prohibited.

### 5. Disconnect, reconnect and revoke safely

**User story:** Losing a network connection does not lose my work or leave remote control open.

5.1 **Disconnect** SHALL immediately stop local input, clear pixels and release
the viewer. Closing a tab or losing the connection SHALL release the server's
capture, input and viewer claim within the liveness bound below, even without
a final browser message. Neither action SHALL log out the identity or terminate
its applications. Explicit disconnect SHALL NOT automatically reconnect.

5.2 WHEN I choose **Reconnect**, the service SHALL repeat admission against
current state, obtain a new attachment and show a fresh full frame before
allowing control. An old connection SHALL NOT supply frames or commands to its
successor. Restoring a page from browser history SHALL NOT reveal old pixels.

5.3 ON logout, expiry, revocation of view access, loss of route authority,
replacement of the login generation, guest restart, mount detachment, display
owner change or loss of the authorized capture source, the service SHALL
invalidate the old attachment, stop capture and input, and discard pending
data. It SHALL NOT wait for another request to notice revocation. A new login
with the same lifetime session ID or a reused display identifier cannot revive it.

5.4 IF only control permission is withdrawn, the service SHALL reset held input
and reject further events. It may keep displaying **View only** only while view
permission and every binding remain valid. No permission change grants focus.

### 6. Keep desktop content private and operations accountable

**User story:** My screen and keystrokes stay between my browser and my workspace.

6.1 All browser traffic SHALL stay on the existing identity-bound TLS path.
No new public listener, host TLS termination, direct browser-to-guest network
route, third-party signaling or relay, or separately accessible VNC/RDP service
is permitted. Capture and input belong inside the exact guest.

6.2 Desktop operations SHALL be defined by the sealed plugin schema, discovered
through the guest's own 3tchedFS namespace and admitted through `Runtime::call`.
No backend effect before tracker `Running`. A write or socket open is not a
receipt. A live stream SHALL be scoped to its admitted operation and current
authority; it SHALL NOT create a second control plane or put frames into shared
state. Lifecycle state follows committed SHM and the existing receipt rules.

6.3 The chat UI MAY hold the current desktop tree, window titles, patches,
pixels and input state in memory only for the admitted viewer. The application
SHALL NOT put desktop data parts, screen content, window titles, keystrokes
or pointer payloads into conversation messages, history, model context,
long-term agent memory, vectors, logs, receipts, browser persistence,
recordings or analytics.
Private keys and credentials SHALL NOT enter desktop data parts or any of
those destinations. Only policy-permitted lifecycle metadata such as operation
reference, outcome, reason class and duration may be retained. Existing
Personal-mode ledger exclusions still apply.

6.4 WHEN the viewer detaches or loses admission, the UI SHALL discard its
tree, status, queued updates, input and pixel buffers. Reload or history
restore SHALL NOT reconstruct a desktop from the conversation. A newly
admitted attachment SHALL hydrate from the guest's current state.

### 7. Choose and change graphical availability

**User story:** I can provision a chat-only container and later enable or
disable its desktop without rebuilding it or losing my identity or files.

7.1 During human provisioning the owner SHALL have one **Desktop** choice:
**Off (no graphics)** or **On demand**. Off is the safe default. Preserve
that choice across login, restart and retries. Existing containers with no
recorded choice SHALL NOT be started or shut down by migration. Block new
desktop admission until configured. Service and subsidiary callers remain
ineligible.

7.2 With Desktop Off, normal chat and authorized non-graphical operations
SHALL remain available. No managed graphical session, display manager,
desktop agent, encoder or stream SHALL start, including on a forged open.
Keep the installed packages, defaults, home, mounts, identity and grants
unchanged. Off controls execution, not image size or package installation.

7.3 A separately authorized owner SHALL be able to change **Desktop** in
workspace settings after provisioning. Switching to On demand SHALL NOT
launch anything, grant permissions or log in the user. The next explicit
Open still requires all admission and native checks. Missing desktop support
SHALL NOT trigger installation.

7.4 When disabling a starting or running managed session, warn that applications
will close and unsaved work may be lost. Require explicit confirmation for
that session; cancellation preserves it. Once accepted, block new opens, fence
pending starts, stop viewing and input, and request a graceful stop of only
that desktop. Do not terminate the guest OS, chat, identity, other sessions
or force-kill applications. A normal Disconnect SHALL never perform this action.

7.5 Show requested mode separately from actual state. Do not report **Off**
as complete until graphics have stopped. If ownership is uncertain, an app
blocks logout or the guest cannot acknowledge shutdown, keep admission
disabled, show **Stop pending** with a safe recovery action, and never stop a
replacement session. Concurrent, stale or replayed changes SHALL NOT overwrite
newer choices, lose work or start a desktop.

### 8. Bound resource use across containers

**User story:** Idle containers do not pay for streaming, and busy desktops
do not prevent other users from chatting or releasing resources.

8.1 Off and never-opened On demand containers SHALL allocate no desktop
framebuffers, encoders, per-viewer workers or streaming connections.
Disconnect SHALL release viewer resources within the liveness bound even
on a static screen. A retained graphical workspace still consumes resources;
it SHALL NOT be silently evicted to admit someone else.

8.2 Enforce finite per-host limits for resident managed desktops, simultaneous
starts, viewers, queued bytes and encoding work, plus the single-viewer rule
and per-viewer memory limits. Reserve before effects. Refuse excess work
with a recoverable busy result; no unbounded wait, cross-identity details or
implicit termination of another user's workspace.

8.3 Cancellation, revocation and disabling SHALL be able to progress at
capacity. Reclaim reservations on proven release; reconcile unknown starts
and resident workspaces after restart before admitting new load. Report only
bounded, non-content resource counters under authorized scope.

## V1 success criteria

Use two isolated test identities with visually distinct desktops and a third
case with no desktop permission. Start with an authorized Gnoppix fixture
matching its installed desktop. Cover native X11 and compatible Wayland with
separate fixtures where necessary; do not convert the Gnoppix guest to make
both cases pass. Run only on request, with non-sensitive data.

| Scenario | Pass condition |
|---|---|
| Everyday use | Open an editor, type, select and drag text, scroll and switch fullscreen. Disconnect and reopen: the same unsaved text remains while the workspace lives. No extra sign-in. |
| Installed desktop | Record installed, configured and live session facts separately. Use the existing eligible session even if the configured default differs. A cold start uses only the configured owner. No package, default, login or compositor change. |
| Protocol selection | Exercise native X11 and native Wayland including XWayland applications. Both show the entire designated desktop. Reject ambiguous ownership, missing capture, cancelled consent and source substitution without launching another desktop. |
| Adapter rights | Exercise capture without native input and native input without sealed control. Both remain view-only. Test fractional scaling, orientation, changed output size and revocation without stale clicks or pixels. |
| Chat and desktop | Open Desktop in the current canvas, focus chat and type, use the model picker, and switch to generated UI and back. No click or text leaks to the guest. The conversation, draft and unsaved editor contents survive; control stays released. |
| Hybrid stream | With no model turn running, move a guest window and change its graphical content twice after first paint. The Svelte window moves and its own viewport repaints without a manual refresh or a whole-desktop image. A static sibling stays intact. |
| Conversation isolation | Stream repeated patches and tiles while sending a normal message. The conversation gains only the ordinary exchange; no desktop data reaches model input or saved history. Detach and restore blank, then explicitly reconnect to fresh guest state. |
| Isolation | Copy the URL between identities, swap stale handles, try a foreign origin and send input as a viewer. Zero unauthorized pixels, input events or desktop starts. |
| Revocation | Revoke while a modifier and mouse button are down. No new output or input is admitted after invalidation; held state is reset. A reachable viewer blanks within 1 second of notification. |
| Broken connection | Silently cut the transport while the screen is static. Within 10 seconds the viewer blanks and the guest releases its claim. A new attachment accepts no old input. |
| Responsiveness | On a warm 1920×1080 desktop at ≤40 ms RTT and ≥20 Mbit/s available bandwidth, at least 19 of 20 opens render within 3 seconds. Across 100 typed characters, p95 physical input to visible change is ≤200 ms. Cold start shows progress and completes or reports a recoverable failure within 30 seconds. |
| Recovery | Race two opens, cancel during startup, restart the guest and replace the login generation. No duplicate session, stuck input, stale frame or teardown of a newer attachment. Chat works without desktop packages. |
| Mode switch | Provision with the default and explicitly On demand. Enable, open, disconnect, cancel disabling, then confirm and restart. Verify chat continuity, unchanged identity/files, no automatic startup, and no managed graphics after confirmed stop. A blocked logout or stale confirmation cannot produce a false Off or kill a successor. |
| Capacity | With small isolated limits, hold a resident desktop after disconnect, saturate each budget and attempt one more open. Confirm bounded refusal before new work, usable chat and cleanup, exact capacity recovery and no eviction. Restart accounting during an uncertain start and repeat. |

## Engineering constraints and verification

**Stack and ownership.** Rust 2024 on `x86_64-unknown-linux-gnu` in
`crates/op-grpc-bridge/src/` for admission and the guest door;
`crates/op-plugins/src/state_plugins/` for sealed contracts; `crates/_3tched-fs/`
for the existing mount and transport. The [current Golden selector](../../../deploy/lib/golden/ui-stage.sh)
requires [pinned 3tched.com](../../../vendor/3tched-ui/source.pin.json), not the
older vendored frontend. Its `src/container-chat/` app uses Svelte 5, SvelteKit 3,
Vite 8 and `@json-render/svelte` 0.20. Declare every visible control and the
display surface in the active catalog and implement them in its Svelte registry.
Remote pixels are data, never HTML or an executable UI specification.

**Code style.** Keep Rust names in `snake_case`, propagate errors and reject a
stale binding before effects. For example, the existing guest door verifies its
mount before reading a publication (`container_ui_door.rs`):

```rust
fn verify_binding(&self) -> Result<()> {
    self.mount.verify_binding()?;
    self.publication(Select::Check).map(drop)
}
```

**Testing strategy.** Rust unit tests beside the owning modules cover identity,
grants, expiry and cancellation. Bridge integration tests cover admission,
receipts and revocation during streaming. Vitest tests beside the container UI
cover focus, scaling and lifecycle transitions. A real guest and browser are
required for the scenarios above; a component test or build cannot establish
isolation, working input or latency. Keep only timings and redacted outcomes.

**Commands for future work** (not run by this specification). From the backend
root, one Cargo command at a time. Tests, lint and checks are owner-requested only.
These existing regression filters do not exercise an unimplemented desktop.

```sh
CXXFLAGS="-include cstdint" cargo build --locked --target x86_64-unknown-linux-gnu -p op-grpc-bridge
cargo test --locked --target x86_64-unknown-linux-gnu -p op-grpc-bridge --lib sid1_checks::tests
cargo test --locked --target x86_64-unknown-linux-gnu -p op-grpc-bridge --lib container_ui_door::tests
cargo test --locked --target x86_64-unknown-linux-gnu -p op-grpc-bridge --lib tracker_hub_tests
```

From the `3tched.com` checkout, with its locked dependencies installed (Node 22.22.2 or newer in the 22.x line):

```sh
VITE_CONTAINER_CHAT=1 npm run dev -- --host 127.0.0.1
npm run type-check
npm run lint -- src/container-chat
npm run test -- src/container-chat
npm run build:container
```

**Boundaries**

- **Always:** preserve login, session isolation, existing chat behavior and the user's work. Fail closed when authorization or ownership is uncertain.
- **Ask first:** changes to grants, dependencies, guest image composition, release configuration or live policy. This spec defines a switch, not permission to change any existing container or close its applications.
- **Never:** infer identity from browser data, install a replacement desktop, switch the guest's default, enable automatic login, bypass consent, expose a host display, bypass the tracker, mutate an accepted seed or resurrect Waypipe.

## Out of scope for V1

- Shared access, invite codes, unattended third-party support and multiple viewers require delegation and consent rules beyond a single owner.
- Clipboard sync, file transfer, audio, microphone, camera, printing and recording add independent data channels.
- Multiple displays, mobile touch gestures and native clients require additional input and layout contracts.
- New WireGuard provisioning, host administration, remote machine discovery and replacing the existing chat UI are not desktop access.

## Approval record

On 2026-12-17 the owner approved the private guest, optional control, persistent
applications and chatbot background canvas. The subsequent direction to use
Gnoppix's existing desktop supersedes a product-wide XFCE requirement. The updated
[design](design.md) and [tasks](tasks.md) were approved on 2026-12-17,
including both display protocols, Off by default, post-provision changes,
graceful shutdown and host capacity limits.

On 2026-12-17 Jeremy explicitly approved on-demand cold startup of his chosen
XFCE on Xorg (`xfce.desktop` → `startxfce4`) **only in his bound Gnoppix guest
as `gnoppix` (UID 1000)**, not for another guest or a service principal.
Each start still requires his explicit authenticated **Open desktop** in
**On demand**, sealed `cap.desktop.view@v1` and `cap.desktop.start@v1`, proven
session absence, a fixed guest-managed launch unit and reserved capacity.
Deny startup on uncertainty. No boot or login autostart is authorized.
This approval changes no grants, view or control rights, or live policy.
It does not establish that a unit, package or implementation exists or that
anything has been deployed or started.
