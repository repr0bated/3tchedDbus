# Requirements — Browser Desktop — V1

**Status:** Approved by the owner, 2026-12-17. Spec ID: `browser-desktop`.
Approval covers the requirements and [design](design.md) work only. It does not grant access, change a running identity or authorize deployment.

## Objective

As a user with an existing WireGuard-bound sealed identity, I want to open
**Desktop** in my browser, see my actual Linux workspace and use its applications
without a second sign-in, a browser extension or a remote desktop client.

The reference is the experience of Chrome Remote Desktop, not its service. A user
opens an editor, types a line, disconnects, and opens Desktop again. If the same
workspace is still running and access is still allowed, the unsaved line is there.
A different identity cannot see the editor, even with a copy of the page URL.

## Approved scope

- **Target:** one private graphical session in the human user's own identity
  container. Not the host console, the host's Chrome Remote Desktop session,
  a chatbot or a selectable machine. The optional XFCE workspace is the first
  supported target; a desktop image is not evidence that a session is running.
- **Interaction:** one viewer at a time, in the existing chatbot workspace tab.
  XFCE fills the background canvas behind the floating chat. Live viewing and
  separately authorized keyboard and pointer control are supported. Current
  desktop Chrome/Chromium is the V1 acceptance browser.
- **Lifetime:** open on demand, reattach where possible. Disconnect ends the
  viewer, not the applications. Existing identity and workspace policy, not a
  browser tab, decides when the workspace ends.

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
  the guest. The older [browser handoff](../browser-lungs-handoff/requirements.md)
  describes SNI selection and a lungs receiver; neither is a desktop selector.
  Permission to open the opaque carrier does **not** permit viewing or input.
- [Workspace preparation](../../../deploy/workspace-desktop/README.md) keeps
  graphical boot and automatic login disabled. The [host CRD launcher](../../../deploy/chrome-remote-desktop/README.md)
  is unrelated. No existing desktop capture or control operation is assumed.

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
reattach to the existing eligible session for my bound guest user. IF none
exists, it MAY start one only on a desktop-enabled guest with explicit start
permission. Starting the guest OS, provisioning a user or installing a desktop
is not part of this action.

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

3.5 WHEN I choose **Open desktop**, XFCE SHALL fill the existing workspace
canvas in place of generated UI. No new page, tab or window SHALL open. The
floating chat, model picker and navigation SHALL remain usable above the
desktop, including in fullscreen. Changing chat size SHALL NOT restart XFCE.

3.6 WHEN I interact with chat or another overlay, desktop control SHALL be
released before that interaction. Clicking, typing, scrolling or dragging on
an overlay SHALL NOT pass through to the guest. Closing or minimizing an
overlay SHALL NOT recapture input.

3.7 WHEN I switch back to generated UI, the viewer SHALL detach without
terminating the workspace or resetting the conversation. Returning to Desktop
SHALL recheck access and present a fresh frame with input released. An incoming
chat rendering SHALL NOT replace a live desktop without my choice.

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
replacement of the login generation, guest restart, mount detachment or display
owner change, the service SHALL invalidate the old attachment, stop capture and
input, and discard pending data. It SHALL NOT wait for another request to notice
revocation. A new login with the same lifetime session ID does not revive it.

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

6.3 The application SHALL retain only policy-permitted lifecycle metadata such
as operation reference, outcome, reason class and duration. No screen content,
window titles, keystrokes, pointer payloads, private keys or credentials in
logs, receipts, chat, history, browser persistence, recordings or analytics.
Existing Personal-mode ledger exclusions still apply.

## V1 success criteria

Use two isolated test identities with visually distinct desktops and a third
case with no desktop permission. Run only on request, with non-sensitive data.

| Scenario | Pass condition |
|---|---|
| Everyday use | Open an editor, type, select and drag text, scroll and switch fullscreen. Disconnect and reopen: the same unsaved text remains while the workspace lives. No extra sign-in. |
| Chat and desktop | Open Desktop in the current canvas, focus chat and type, use the model picker, and switch to generated UI and back. No click or text leaks to XFCE. The conversation, draft and unsaved editor contents survive; control stays released. |
| Isolation | Copy the URL between identities, swap stale handles, try a foreign origin and send input as a viewer. Zero unauthorized pixels, input events or desktop starts. |
| Revocation | Revoke while a modifier and mouse button are down. No new output or input is admitted after invalidation; held state is reset. A reachable viewer blanks within 1 second of notification. |
| Broken connection | Silently cut the transport while the screen is static. Within 10 seconds the viewer blanks and the guest releases its claim. A new attachment accepts no old input. |
| Responsiveness | On a warm 1920×1080 desktop at ≤40 ms RTT and ≥20 Mbit/s available bandwidth, at least 19 of 20 opens render within 3 seconds. Across 100 typed characters, p95 physical input to visible change is ≤200 ms. Cold start shows progress and completes or reports a recoverable failure within 30 seconds. |
| Recovery | Race two opens, cancel during startup, restart the guest and replace the login generation. No duplicate session, stuck input, stale frame or teardown of a newer attachment. Chat works without desktop packages. |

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
- **Ask first:** changes to grants, software dependencies, guest image composition, desktop lifetime policy or release configuration. No live changes under this spec.
- **Never:** infer identity from browser data, enable automatic login, expose a host display, bypass the tracker, mutate an accepted seed or resurrect Waypipe.

## Out of scope for V1

- Shared access, invite codes, unattended third-party support and multiple viewers require delegation and consent rules beyond a single owner.
- Clipboard sync, file transfer, audio, microphone, camera, printing and recording add independent data channels.
- Multiple displays, mobile touch gestures and native clients require additional input and layout contracts.
- New WireGuard provisioning, host administration, remote machine discovery and replacing the existing chat UI are not desktop access.

## Approval record

The owner approved all three scope decisions on 2026-12-17: the user's own
container with XFCE, keyboard and mouse control alongside view-only access,
and applications surviving viewer disconnect under workspace lifetime policy.
The owner confirmed the chatbot background canvas as the default desktop
surface, with floating chat and in-place switching (R3.5–3.7), and approved
the [revised design](design.md) on 2026-12-17 for [task breakdown](tasks.md).
