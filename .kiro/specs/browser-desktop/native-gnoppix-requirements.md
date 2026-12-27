# Native Gnoppix remote desktop — V1 requirements delta

**Status: proposed for requirements review.** The owner selected the native window and gRPC topology. The RPC, client, key availability and deployment are not established. This delta replaces the browser presentation and transport requirements of [Browser Desktop V1](requirements.md) for this client only. Its guest isolation, lifecycle, policy and capacity requirements still apply. Unlike [Linux desktop integration](../linux-desktop-integration/requirements.md), the applications run in the identity guest, not on the viewing machine.

## 1. Open my own workspace

**Story:** As a Gnoppix user, I want one sign-in and a native desktop window without opening a browser.

1.1 WHEN I choose **Open desktop** after WireGuard/Decoy sign-in, the client SHALL connect through the admitted route to my identity container's TLS door with verified server identity and HTTP/2. The proposed bidirectional `/threetched.mount.v1.RemoteMount/Desktop` SHALL carry both guest pixels to the client and input back. Extend the existing [RemoteMount service](../../../crates/op-linux-desktop/proto/remote_mount.proto), not a new package or plugin proto. No browser, webview, chat turn, VNC/RDP, public listener or alternate media path is required or permitted.

1.2 BEFORE opening, the client SHALL establish `Challenge`/`Attach` on that connection with the identity's authorized perspective signer, fresh challenge, TLS exporter, route generation and session epoch. IF proof, signer, current login or trusted door is unavailable, the client SHALL refuse without copying a private key, minting credentials or falling back to an address or asserted identity. WireGuard sign-in alone is not mount proof.

1.3 WHEN attached, the client SHALL obtain its verified session from the current sealed `identity_sled.get_own_identity({})` result (`identity.session_id`, `principal_id`) through the pinned mount view. The door SHALL match it to the caller's committed sled, live login and exact container binding. Missing `cap.identity.sled.self.read@v1`, stale views or mismatches SHALL fail closed. No client-supplied target, cached grant list or session ID confers authority.

## 2. Admit only permitted operations

**Story:** As a workspace owner, I can view my desktop without needing control, startup or configuration rights.

2.1 EACH open SHALL use the door's own identity-bound 3tchedFS carrier and sealed `browser_desktop.open({})` via `bind_desktop`, `submit` and `agent::handoff`. Preserve `Runtime::call`, tracker Running before effects, the live guard, matching confirmed terminal receipt, activation and guest-local Unix descriptor handoff. No generic call, socket success or RPC acknowledgment substitutes for admission. IF the outcome is uncertain, report it as unknown, release the claim and never retry the effect automatically.

2.2 The service SHALL check the independent [sealed capabilities](../../../crates/op-plugins/src/state_plugins/browser_desktop.rs) against current grants. No sign-in, attachment, mode or desktop profile grants any of them:

| Capability | Permitted action |
| --- | --- |
| `cap.desktop.view@v1` | Required to open and continue viewing one eligible output. |
| `cap.desktop.start@v1` | Additionally required for the fixed guest launch only after explicit Open, On demand, proven absence and reserved capacity. |
| `cap.desktop.control@v1` | Additionally required for focused input with effective guest permission. |
| `cap.desktop.configure@v1` | Separate `browser_desktop.set_mode` policy only; never inferred from Open. |

2.3 IF Off, ownership is ambiguous, another viewer holds the claim or the chosen display is inaccessible, the service SHALL deny without substituting a host or other session. Preserve the guest lock. The initial target is the bound Gnoppix user's existing XFCE/Xorg workspace. [Hyprland/Omarchy assets](../../../deploy/workspace-desktop/README.md) are future configuration, not launch authorization or proof of working Wayland. A Wayland guest requires authorized full-output capture and separately authorized input; never use XWayland as a substitute or bypass consent.

## 3. See a live frame and control it safely

**Story:** As a remote user, I know when my screen is current and when my keyboard and pointer are captured.

3.1 UNTIL the first complete, validated frame of the current attachment is painted, the window SHALL show Connecting or startup progress, never Connected or input-ready. Render or fail recoverably within 30 seconds from Open, including consent. At 1920×1080, ≤40 ms RTT and ≥20 Mbit/s, at least 19 of 20 warm opens SHALL paint within 3 seconds; p95 input-to-visible change across 100 typed characters SHALL be ≤200 ms.

3.2 WHILE streaming, enforce the smaller of sealed limits and 64 KiB downstream/4 KiB upstream per application record, one unpresented frame and 512 KiB outstanding display credit. Credit decoded chunks so larger frames can complete. Bound decoded dimensions, queues and work; coalesce obsolete changes. Release, cancellation and revocation SHALL progress even under backpressure. IF the base, geometry or output epoch changes, suspend control and require a fresh complete image before refocus.

3.3 WHEN I explicitly capture a focused live display, show active control and a local keyboard escape. Reject malformed, duplicate, stale and out-of-bounds events at the guest. ON blur, release, interruption or control withdrawal, stop forwarding and reset held keys/buttons at the guest. IF control is denied but viewing remains safe, stay **View only**. Never regain control on focus alone.

3.4 ON disconnect, logout, expiry, loss of view, guard, route, mount or source, or replacement of guest or login, stop input and capture, blank the window and discard pending data. Detect silent failure and release the viewer within 10 seconds even on static screens. Disconnect SHALL NOT terminate applications. Explicit reconnect requires fresh connection proof, admission and a complete frame. Never replay opens, input or stale pixels.

3.5 ONLY authorized lifecycle metadata and receipts may enter state or the ledger. Pixels, input, decoded buffers and proof material SHALL NOT enter shared state/SHM publications, logs, receipts, chat or the ledger. Keep media transient and attachment-private.

## Review and acceptance

The existing door avoids another credential or listener; a long-lived gRPC stream adds flow-control and cancellation pressure. `StateSync.Subscribe` publishes state, `PluginService.CallMethod` is unary and `RemoteMount.WatchProgress` reports operation progress. None is a media channel. Preserve the Rust error and guard conventions of [mount.rs](../../../crates/op-linux-desktop/src/mount.rs) and [desktop_agent.rs](../../../crates/op-grpc-bridge/src/desktop_agent.rs), e.g. `ensure!(receipt.operation_id() == guard.operation_id(), "foreign desktop receipt");`.

Future focused regressions, only when authorized: `cargo test --locked -p op-linux-desktop --lib mount::tests` and `cargo test --locked -p op-grpc-bridge --lib desktop_workspace::agent::tests`. Acceptance also requires a real native client and guest with no browser: deny absent proof, wrong identity, missing grants and mismatched receipts; race two opens; revoke during a held drag; stall a large frame; cut a static stream and reconnect without replay. Retain timings and redacted outcomes only.

**Owner decisions still open:** Which trusted client component may use the existing perspective signer, and what approved enrollment path applies if absent? Is XFCE/Xorg sufficient for first acceptance, or is private Hyprland with working capture and input a release prerequisite? Neither answer authorizes new grants, key distribution or deployment.
