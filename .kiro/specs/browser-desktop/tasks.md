# Implementation Plan — Browser Desktop — V1

**Status: approved 2026-12-17.** This replaces the fixed-XFCE task list.
Use the [requirements](requirements.md) and [design](design.md) together.
Target the desktop **already installed in Gnoppix**. No separate browser page,
replacement desktop, second login or automatic graphical startup.

**Chatbot streaming amendment (2026-12-28):** [R3.9–3.11 and R6.3–6.4](requirements.md)
apply to the browser background only. Prior transport milestones below are
historical, not acceptance of the hybrid renderer. Leave the standalone
desktop client unchanged.

The [owner-reported Gnoppix fixture](requirements.md) is not live verification
or startup authority. **Delta 2026-12-17:** guest CRD is retired (operation
`f5d38dfb`, completed 16:35Z) and Gnoppix has no graphical or logind session.
Task 12's attach path has nothing to bind to; **Open desktop** needs a cold
start through task 14. Jeremy [approved on-demand cold startup](requirements.md#approval-record)
of his chosen XFCE on Xorg session in his bound Gnoppix guest.
At Jeremy's ask, `cap.desktop.start@v1` (17:55Z) and `cap.desktop.view@v1` (17:56Z) were granted to the Gnoppix principal `43eb4baa…` (`gnoppix-evaluation-wg`); `cap.desktop.control@v1` and `cap.desktop.configure@v1` are not granted. The grants do not start a session. The guarded request is source only. The [exact host binding and fixed guest launch prerequisites](design.md#gnoppix-cold-start-prerequisites-task-14) have not been provisioned by this work.
Task 12's CRD/Xorg case is now a test fixture only. Leftover CRD config files (`deinstall ok
config-files`) are not evidence of a session. Jeremy approved task 13’s restricted D-Bus
service, guest policy and opt-in packaging **in source only**. Native dependencies, guest
image integration, live changes and the UI repository’s mandatory pre-commit checks require separate
approval. Updating the release pin is a later, separate gate.

## Execution rules

- Work one numbered task at a time. **After** refers to task numbers;
  **Requirements** refers to acceptance criteria. Start each change with its
  regression cases. Checkboxes track implementation, not test or release status.
- **Verify** describes future checks, not results. Run only on owner request
  using the [scoped commands](requirements.md#engineering-constraints-and-verification)
  and the named cases. Use disposable fixtures, native GNU Rust and one Cargo
  process at a time. Record unrun checks as unverified.
- No live changes, reseals, deployment, grant edits or forced logout. Dependency,
  guest packaging beyond task 13, live policy and release-pin changes require separate approval.
- Paths: `P/` = `crates/op-plugins/src/state_plugins/`, `F/` = `crates/_3tched-fs/src/`,
  `B/` = `crates/op-grpc-bridge/src/`, `C/` = `crates/op-cozo-store/src/`,
  `G/` = `deploy/workspace-desktop/`. `UI/` = `src/container-chat/` in the
  [pinned 3tched.com project](../../../vendor/3tched-ui/source.pin.json).
  Desktop-specific files are proposed. Put Rust tests beside their owners.

## Provision a chat-only or desktop-capable container

- [x] 1. Define the sealed mode and desktop operations.
  - **After:** none. **Files:** `P/{identity_sled,browser_desktop,mod}.rs`, `crates/op-blob/src/descriptor.rs`, `crates/op-plugins/Cargo.toml`, `Cargo.lock`, `vendor/xdg-desktop-portal/`.
  - **Accept:** Share one `DesktopMode` (`off`, `on_demand`) between human provisioning and settings. Register `browser_desktop` through `PluginReg`. Declare `open({})`, `set_mode`, private lifecycle state and independent view, start, control and configure capabilities. Mode and carrier access grant none of them.
  - **Verify:** Validate the typed declarations after a seal round trip, including upstream portal signatures and stable provisioning field numbers. Reject caller-supplied target, display, adapter, credential, unknown mode, unknown fields and implicit authority. Only the empty object opens a viewer.
  - _Requirements: 1.1, 1.3, 4.1, 6.2, 7.1, 7.3_

- [x] 2. Carry the provisioning choice through the active human owner.
  - **After:** 1. **Files:** `B/{runtime_identity_owner,runtime_identity_seed,runtime_identity_clean,runtime_identity_native}.rs`.
  - **Accept:** Extend human preparation, preflight and `provision_container` with `desktop_mode`. Resolve omitted choices to Off for new bindings. Bind the initial choice to the confirmed request. Preserve the digest-pinned native plan, caller, expected revision, existing human UUID and storage checks. Reject opt-in for other creation modes.
  - **Verify:** Cover omitted and explicit modes, preflight versus confirmed choice, foreign target, old plan and altered digest. No preflight starts graphics, modifies storage or changes a grant.
  - _Requirements: 1.2, 2.1, 7.1, 7.2_

- [x] 3. Persist initial policy and subsequent revisions atomically.
  - **After:** 2. **Files:** `C/{lib,identity_transactions}.rs`, `C/identity_transactions/{native_attachment,desktop_policy}.rs`, `B/runtime_identity_native.rs`.
  - **Accept:** Initialize the policy under stable owner and native UUID in the adoption transaction. Support revision-checked updates and durable stop intent. Keep initial request evidence separate from mutable policy. An old missing record blocks opens without killing an existing desktop.
  - **Verify:** Retry adoption after a later policy change, alter a replayed choice, race two revisions and restore after interruption. Preserve policy through login, rename and same-binding upgrade; never inherit it on foreign replacement.
  - _Requirements: 1.2, 6.2, 7.1, 7.3, 7.5_

- [x] 4. Expose the provisioning switch to authorized operators.
  - **Source only:** The 3tched.com changes remain uncommitted pending approval for that repository’s required pre-commit checks.
  - **After:** 3. **Files:** `UI/shell/{ChatCanvas.svelte,DesktopProvisioning.svelte,DesktopProvisioning.test.ts}`, `UI/app/session.ts`.
  - **Accept:** Present the schema-derived **Desktop: Off (no graphics) / On demand** choice in the trusted human provisioning flow. Show the effective choice before submission and use the existing sealed preparation and provision methods. Render only where the operator already has provisioning authority. Never create an alternate provisioning client.
  - **Verify:** Exercise both selections, omission, cancelled submission, stale confirmation and a caller without provisioning authority. No desktop launch, extra identity or accepted local-only setting.
  - _Requirements: 1.1, 6.2, 7.1, 7.2_

## Bind the viewer and bound the host workload

- [x] 5. Preserve exact mounted-stream provenance through TLS upgrade.
  - **After:** 1. **Files:** `F/{duplex,mounted}.rs`, `B/{tls_door,container_ui_door}.rs`.
  - **Accept:** Only the mounted `browser_carrier.browser_tls` accept branch supplies a private reference to its actual file description. Retain the permit and shutdown signal through the upgraded connection.
  - **Verify:** Compare mounted and loopback requests with identical headers. Close the carrier during upgrade; authority and permit must be released. Chat still works.
  - _Requirements: 1.1, 1.3, 1.4, 6.1_

- [x] 6. Bind the prepared call to one live carrier.
  - **After:** 5. **Files:** `F/{fuse_duplex,fuse_fs,mounted,dispatch}.rs`, `B/runtime_fuse.rs`.
  - **Accept:** Extend the prepared-call mechanism before the first write. Pin carrier, lease, mount, caller, operation ID, target and schema. Consume once; expire after five seconds or carrier close. Never put the binding in JSON or browser data.
  - **Verify:** Swap carriers, mounts and targets, write before binding, replay, expire or close mid-bind. Require zero guest effects and unchanged ordinary mounted calls.
  - _Requirements: 1.2, 1.3, 2.4, 5.2, 6.2, 6.3_

- [x] 7. Implement a restricted, pollable guard descriptor.
  - **After:** 6. **Files:** `F/{fuse_fs,fuse_desktop,mounted,dispatch}.rs`, `B/runtime_fuse.rs`.
  - **Accept:** Bind one separate guard FD to the operation. Allow only preparation, resource and authority decisions, wakeups and release. Enforce rights at the mount, independent of blocking write/`fsync`. Charge existing handle and byte budgets. Unsupported mounts refuse.
  - **Verify:** Withhold the receipt while cancelling. Reject a second guard, guessed operation, receipt read, method write and carrier access. A retained copy cannot revive a closed operation. Reclaim every charge exactly once.
  - _Requirements: 1.3, 2.4, 5.1, 5.3, 6.2, 8.3_

- [x] 8. Gate admission on the current human, policy and single-viewer claim.
  - **After:** 3, 7. **Files:** `B/{lib,runtime,runtime_fuse,runtime_desktop}.rs`.
  - **Accept:** Revalidate the committed WireGuard-bound SID1, owner, genesis, activation, anchor, scope, expiry, generation, schema, mount, native binding and carrier/view grants. Reject Off or unknown mode before agent activation. Under `Running`, compare-and-claim one viewer per stable workspace. Release only by matching claim ID.
  - **Verify:** Race two opens and late cancellation. Reject forged opens while Off, unbound RPC, expired login, mismatched native namespace, service, subsidiary and host callers before revealing occupancy or starting a worker.
  - _Requirements: 1.1–1.4, 2.1, 2.3, 2.4, 4.1, 6.2, 7.2_

- [x] 9. Reserve host capacity before expensive work.
  - **After:** 8. **Files:** `B/{lib,runtime,runtime_desktop,desktop_capacity}.rs`.
  - **Accept:** Enforce finite ceilings for pending opens, resident workspaces, concurrent starts, viewers, bytes and encoder work. Reserve the viewer bundle atomically; require a separate guarded cold-start reservation. Account once for a warm workspace. Reject overload promptly without waiting inside the root gate or evicting disconnected users.
  - **Verify:** Set tiny isolated ceilings and race the final slot of each. Distinguish authorized **Desktop busy** from **Desktop already in use**. Confirm bounded queues, no partial reservation leaks and capacity for chat, revocation and stop.
  - _Requirements: 2.4, 3.4, 8.1–8.3_

- [x] 10. Fence grants, mode changes and native ownership loss immediately.
  - **After:** 9. **Files:** `B/{runtime_desktop,desktop_authority,runtime_fuse,browser_route_generation}.rs`.
  - **Accept:** Arm route, identity, policy, schema, expiry, mount, grant-replacement and native-owner notifications before final admission. Serialize guard decisions with invalidation. Freeze output on change; close on uncertainty or watcher loss. Remove control independently. Never activate new rights on an old attachment.
  - **Verify:** Replace grants atomically, lose a watcher, disable while opening, detach a mount and change generation without changing lifetime ID. Invalidate while the root gate is held. A control-only downgrade keeps only valid capture.
  - _Requirements: 1.2, 1.4, 4.1, 5.3, 5.4, 7.4, 8.3_

- [x] 11. Complete a short tracked handoff and publish private lifecycle state.
  - **After:** 10. **Files:** `B/{runtime,runtime_desktop,runtime_fuse,mutation_engine,tracker_hub_tests}.rs`.
  - **Accept:** Issue `prepare` only after `Running`. Bound the exchange to two seconds. Acknowledge an existing session or accepted job; never wait for consent or frames under the root gate. Activate only after tracker completion, matching door confirmation and fresh authority. Commit private SHM before publishing; preserve ledger coupling and Personal exclusions.
  - **Verify:** Interrupt before `Running`, after submission and before confirmation. No stream on a missing or mismatched receipt. Reconcile uncertainty without duplicate starts. Exercise chat during a stalled viewer; verify redacted state and one receipt.
  - _Requirements: 2.1, 2.4, 3.4, 5.1, 6.2, 6.3, 8.3_

## Reuse the installed guest desktop

- [x] 12. Resolve the real Gnoppix session without selecting a desktop brand.
  - **Source only:** `544ef41558` and `9c8f685e13` pin UID, service invocation, PAM owner, lock and scope. If login1 omits `Display`, bounded listener evidence from same-network-namespace Xorg supplies only a hint. Bind the actual peer before native authentication. Unverified on the guest: executable device/inode match to protected `/usr/lib/xorg/Xorg`, readable inventory, live PAM scope, lock state and user bus. CRD has since been retired.
  - **After:** 11. **Files:** `B/{lib,desktop_workspace,desktop_adapter}.rs`.
  - **Accept:** Separate installed session inventory, approved start target and live session evidence. Use the guest session/service owner, UID, invocation, namespace, bus and verified peer. Select native X11 or Wayland once. Do not execute discovered entries or trust the ISO name, ambient variables or browser input.
  - **Verify:** For the historical guest CRD/Xorg fixture, require typed proof of the designated service invocation, ownership, active peer and user bus before reuse. No duplicate start, takeover or stop. Cover different installed/default/running environments, XWayland alongside Wayland, an inaccessible display, multiple candidates and no live session. Only proven absence permits consideration of startup.
  - _Requirements: 1.2, 2.1–2.3, 2.5, 2.6_

- [x] 13. Activate an isolated guest agent through a restricted D-Bus handoff.
  - **After:** 12. **Files:** `B/{bin/op-grpc-bridge,lib,container_ui,desktop_agent,desktop_agent_bus,desktop_workspace,desktop_adapter}.rs`, `F/{mounted,mounted/desktop}.rs`, `G/{units/desktop-agent.service,desktop-agent.conf,stage-agent.sh,README.md}`.
  - **Source only:** The opt-in overlay does not switch the bare bridge to `guest-ui`. The handoff requires that guest door and a `ContainerBound` mount. The agent cannot launch a session; only the door can dispatch the fixed task 14 job.
  - **Accept:** Activate only on admitted `prepare`. Pin the door's unique bus peer, verify the guard against the agent's own mount, and accept only that FD and one bounded local socket. Use the guest service manager for lifecycle and the exact session user's bus for portals. No host bus, generic method mirror, new listener or capture core dumps.
  - **Verify:** Reject foreign peers, extra FDs, cross-mount substitution, arbitrary addresses and commands. Peer loss releases the attachment, not the workspace. An idle guest needs no running agent.
  - _Requirements: 1.2, 1.3, 2.2, 5.1, 6.1–6.3, 7.2, 8.1_

- [x] 14. Start only the guest's approved installed session and observe its lifetime.
  - **After:** 13. **Files:** `B/{desktop_workspace,desktop_adapter,desktop_agent,desktop_agent_bus,desktop_launch,desktop_authority,runtime_desktop}.rs`, `F/fuse_desktop.rs`.
  - **Source only:** The root guest door obtains `NeedStart` before submitting the fixed job. Dispatch acceptance releases the execution gate; only the matched job, new invocation, unlocked login, idle XFCE owner and verified Xorg peer permit readiness. Uncertain jobs remain charged for task 18 reconciliation. No launch unit, profile or host binding installed.
  - **Accept:** Reuse a verified live workspace even without start permission. Start only on explicit authenticated **Open desktop** in On demand with sealed view and start permissions, proven absence, a fixed guest-managed launch unit and charged capacity. Deny uncertain starts. Enforce [Jeremy’s approved guest, user and session](requirements.md#approval-record) for his Gnoppix workspace. Request that job over guest D-Bus and re-resolve the resulting owner. Watch readiness, lock, exit and replacement. Never install a DE, switch defaults or launch a substitute compositor.
  - **Verify:** Cover attach-only, missing launch path, locked workspace, two opens during one job, cancellation, late readiness, owner replacement and agent loss. An inaccessible active session never triggers a second job. A ready workspace survives disconnect.
  - _Requirements: 2.1–2.6, 3.1, 5.1–5.3, 7.3, 8.2_

## Change Desktop after provisioning

- [x] 15. Implement the authorized `set_mode` mutation and stop confirmation.
  - **After:** 3, 10, 14. **Files:** `B/{runtime,runtime_fuse,runtime_desktop,desktop_policy,desktop_capacity,desktop_authority,runtime_sled_ledger,container_ui_door,identity_mcp}.rs`, `F/fuse_fs.rs`, `C/{identity_transactions/desktop_policy,identity_transactions_tests}.rs`.
  - **Source only:** Use the direct mounted method, not `open`, a prepared tool call or a loopback request. A confirmation in the private reply means no change yet. Every change to Off records **Stop pending**, even without a known generation. Repeating Off preserves the intent. Task 16 owns orderly stop and proof of absence.
  - **Accept:** Accept only the bound human with configure authority, even without an active viewer. Check expected revision. Enabling grants nothing and launches nothing. Disabling a starting or running workspace requires an expiring one-use confirmation bound to caller, revision and job/session generation. Atomically record Off plus stop intent and fence active and queued work.
  - **Verify:** Cancel confirmation, replay it after replacement, issue two conflicting updates and disable during startup. No unconfirmed shutdown, stale overwrite, new admission after Off or implicit authority increase.
  - _Requirements: 4.1, 5.3, 6.2, 7.2–7.5_

- [x] 16. Stop only the confirmed managed desktop and report actual completion.
  - **Source only:** The guest door asks the host for one target on the settings call. Logout is `Logout(false, true)` on the pinned XFCE manager after `IsInhibited(1)`, and only when that user bus already accepts the door's own uid. A denial, inhibitor, unmanaged session, or uncorrelated start stays **Stop pending**. Completion requires the agent, the managed unit, and the graphical session to be gone. No tests, builds, or live changes.
  - **After:** 15. **Files:** `B/{desktop_policy,desktop_workspace,desktop_agent,container_ui_door}.rs`.
  - **Accept:** Stop new frames and input, release held state and cancel consent. Through the non-graphical guest owner, request orderly logout of only the verified managed desktop. Do not wake the guest or spawn an agent solely to disable it. Return **Stop pending** until job, session and agent exit are proven. Retry only against the original fenced intent.
  - **Verify:** Exercise disconnected but running, delayed job acceptance, blocked logout, absent guest, unmanaged session and lost acknowledgement. Never force-kill apps, close chat, terminate the user bus, stop a successor or report false completion.
  - _Requirements: 4.3, 5.1, 7.2, 7.4, 7.5, 8.3_

- [x] 17. Add the post-provision workspace setting and safe recovery UI.
  - **Source only:** The 3tched.com settings control subscribes to `browser_desktop` alone and calls `set_mode` through the door. Open stays disabled with no handler until the carrier-bound view exists; `open` is not a CallMethod. It shows committed mode, phase and revision, keeps Disconnect separate from Turn off, and does not show success before the private feed matches the receipt. Those UI files remain uncommitted pending that repository’s required pre-commit checks. No tests were run.
  - **After:** 4, 16. **Files:** `UI/shell/{ChatCanvas.svelte,DesktopSettings.svelte,DesktopSettings.test.ts}`, `UI/app/session.ts`.
  - **Accept:** Render a trusted catalog control independent of the viewer. Show desired mode and actual phase from private committed state. Distinguish **Disconnect** from **Turn off Desktop**, warn about unsaved work and provide Cancel, Confirm and Retry stop. Disable Open while Off or pending. No optimistic success from a local click or write.
  - **Verify:** Cover keyboard access, read-only callers, changing revisions, cancelled confirmation, pending shutdown, authoritative refresh and enable without auto-open. Preserve the conversation and draft.
  - _Requirements: 3.3, 5.1, 7.1–7.5_

- [x] 18. Reconcile resident and pending charges after failure or restart.
  - **Source only:** A proven stop releases its generation through `release_once` after `ChargeEvidence::Gone`. The guest door reports a later exit only while no viewer is attached, and that releases the same generation. Restart still keeps a charge when evidence is missing. Counters and refusal classes are recorded on the host capacity and logged at recovery. No tests were run.
  - **After:** 14, 16. **Files:** `B/{runtime_desktop,desktop_capacity,desktop_workspace,desktop_policy}.rs`.
  - **Accept:** Reconstruct resident workspaces and uncertain jobs from committed ownership and guest lifecycle evidence before reopening admission. Track exits after a viewer disconnects. Free only the corresponding resource by generation. Publish only bounded counters and refusal classes.
  - **Verify:** Restart accounting during a start, detached session and pending stop. Simulate duplicate exits, missing evidence and reduced limits. No double release, uncharged workspace, silent eviction or disclosure across identities.
  - _Requirements: 2.4, 5.1, 6.3, 7.5, 8.1–8.3_

## Stream one display protocol at a time

Tasks 19–21 record the earlier binary transport work. For chatbot delivery,
the [current browser entry](design.md#browser-entry) supersedes their
WebSocket-specific instructions. Preserve the mounted admission, origin,
receipt, authorization and bounded-record checks on `/api/chat`. Do not
add a second endpoint or require a model turn.

- [x] 19. Implement the shared bounded desktop wire format.
  - **Source only:** Neither the Rust nor the TypeScript codec is reachable from running chat. The TypeScript codec and tests in 3tched.com remain uncommitted pending approval for that repository’s required pre-commit checks.
  - **After:** 7. **Files:** `B/{lib,desktop_wire}.rs`, `UI/desktop/{wire,wire.test}.ts`.
  - **Accept:** Implement matching Rust and TypeScript codecs for `3tched.desktop.v1`. Validate kind, direction, sequence, epoch, geometry, cursor mode, length and overflow before allocation. Limit messages to 64 KiB outbound and 4 KiB inbound within carrier bounds. No protocol or desktop selector.
  - **Verify:** Use common byte vectors for fragmented reads, truncated headers, size edges, wrong direction, wrap, unknown kinds, invalid dimensions and out-of-order events. Reject before effects.
  - _Requirements: 3.1, 3.4, 3.8, 4.4, 5.2, 6.1, 8.2_

- [x] 20. Restrict the WebSocket upgrade to the mounted workspace origin.
  - **Source only:** The guest door installs only `/api/desktop`. The handshake already requires the pinned HTTPS origin, HTTP/1.1, and the V1 subprotocol, and rejects query strings, identity headers, and extensions. The accepted socket waits for connection shutdown and does not bind a desktop. No tests were run for this wiring.
  - **After:** 5, 19. **Files:** `B/{container_ui,container_ui_door,desktop_socket,tls_door}.rs`.
  - **Accept:** Add only the guest `/api/desktop` upgrade. Require positive provenance, exact provisioned HTTPS origin and authority, HTTP/1.1 and the V1 subprotocol. Reject query parameters, identity headers and unsupported extensions. Apply framing protection and compatible CSP. No `/desktop` document.
  - **Verify:** Reject direct loopback, missing configuration, foreign or duplicate origins, wrong port, spoofed Host, credentials and subprotocol mismatch before lookup. Test normal chat, asset loading and door shutdown.
  - _Requirements: 1.1, 1.3, 1.4, 3.5, 6.1_

- [x] 21. Connect the door, mounted receipt and guarded agent.
  - **Source only:** The upgraded socket discovers `browser_desktop.open`, binds the call and guard, and submits `{}`. The agent receives them only after Prepare. The terminal receipt's operation and method are checked before confirmation. Denied, Off, busy, already in use, unavailable and unknown are different wire states. The Prepare deadline is two seconds and the same instant limits startup and consent to 30 seconds. No frames are sent. No tests were run.
  - **After:** 11, 13, 18, 20. **Files:** `B/{container_ui_door,desktop_socket,desktop_agent}.rs`, `F/mounted.rs`.
  - **Accept:** Discover the sealed method, bind the call and guard, submit `{}` and hand off only on `prepare`. Verify terminal receipt, operation and method before activation. Distinguish denied, Off, busy, unavailable and unknown outcomes. Report progress and enforce the 30-second Open deadline across startup and consent.
  - **Verify:** Drop each peer during prepare and confirmation; supply a stale receipt or incompatible mount, agent or wire version. A successful socket upgrade, write or accepted start alone yields no pixels.
  - _Requirements: 1.2, 2.3, 2.4, 3.1, 5.1, 5.2, 6.2, 7.2_

- [ ] 22. Capture a verified native X11 screen.
  - **After:** 12, 21; dependency approval required. **Files:** `crates/op-grpc-bridge/Cargo.toml`, `Cargo.lock`, `B/{desktop_adapter,desktop_x11,desktop_agent}.rs`.
  - **Accept:** Use `x11rb` with the session's existing X authorization. Subscribe to DAMAGE before the first read, subtract pending damage before batch reads and honor masks, stride and byte order. Track pointer motion and XFixes independently. Do not require XTEST for viewing or alter X access control or compositor settings.
  - **Verify:** Cover native full-screen content, composited windows, wrong peer, missing authorization, concurrent damage, cursor-only motion and no input extension. XWayland is not a full desktop fallback.
  - _Requirements: 2.2, 2.5, 2.6, 3.1, 3.2, 4.5, 6.1_

- [ ] 23. Capture an authorized Wayland monitor through the portal.
  - **After:** 12, 21; dependency approval required. **Files:** `crates/op-grpc-bridge/Cargo.toml`, `Cargo.lock`, `B/{desktop_adapter,desktop_wayland,desktop_pipewire}.rs`.
  - **Accept:** Use non-persistent ScreenCast on the verified session bus. Request one monitor without devices. Validate owner and stream identity, use the restricted PipeWire FD and honor format, damage, crop, transform and cursor mode. Return buffers promptly. Cancel requests and discard late results; never bypass consent.
  - **Verify:** Exercise a real compatible compositor with native and XWayland applications, missing portal, denied or unreachable prompt, stream loss, recycled node ID, embedded cursor and metadata cursor. No alternate capture or leaked FD.
  - _Requirements: 2.5, 2.6, 3.1, 3.2, 3.8, 5.3, 6.1, 6.3_

- [ ] 24. Normalize and encode frames under the viewer budget.
  - **After:** 22, 23; dependency approval applies to direct `png` use. **Files:** `B/{desktop_capture,desktop_adapter,desktop_agent}.rs`, `crates/op-grpc-bridge/Cargo.toml`, `Cargo.lock`.
  - **Accept:** Normalize actual geometry, validate checked byte sizes and charge before allocation. Tile in clipped 128-pixel blocks, encode fast PNG only when smaller than RGB24. Handle missing damage on delivered buffers without polling. On the same output's scale, rotation or size change, release input and force a new full epoch. Reject source replacement.
  - **Verify:** Compare both adapters' output for odd dimensions, padded rows, rotation, oversized frames, concurrent updates, changed cursor mode and revocation between read and send. No old pixels or duplicate cursor.
  - _Requirements: 3.1, 3.2, 3.4, 3.8, 5.3, 6.3, 8.2_

- [ ] 25. Bound delivery and detect silent disconnects.
  - **After:** 24. **Files:** `B/{desktop_capture,desktop_socket,desktop_agent}.rs`, `UI/desktop/{transport,transport.test}.ts`.
  - **Accept:** Allow one unpresented frame, up to 512 KiB uncredited data within the carrier budget and at most 30 dirty batches/s. Credit during decode. Pause input on 500 ms interactive lag. Prioritize cancellation and two-second round-trip challenges; expire after eight seconds and finish cleanup within ten.
  - **Verify:** Drive a full frame larger than the credit window, impossible credit, blocked writer and static image. Cut each direction independently with controlled clocks. No deadlock, false static timeout or leaked viewer charge.
  - _Requirements: 2.4, 3.1, 3.4, 4.3, 5.1, 5.3, 8.1–8.3_

## Present the desktop behind chat

- [ ] 26. Decode and present complete current frames only.
  - **After:** 25. **Files:** `B/{desktop_turn,desktop_stream}.rs`, `UI/app/desktop-link.ts`, `UI/desktop/{wire,screen}.ts`.
  - **Accept:** Emit and independently validate the four [chatbot data parts](design.md#chatbot-ui-data-parts). Reconcile tree and status by ID in live state only. Sequence transient patches and route transient tiles by viewport generation. Validate geometry, coverage and base; acknowledge a complete viewport only after paint.
  - **Verify:** Change one window twice after first paint, leave a sibling static and update layout concurrently. Exercise missing patches, oversized changes, corrupt tiles, window ID reuse and late decode after reconnect. Require resynchronization without silent loss, partial paint or stale acknowledgement.
  - _Requirements: 3.1, 3.2, 3.4, 3.8–3.11, 5.2, 5.3, 6.3–6.4_

- [ ] 27. Register a trusted view-only desktop surface.
  - **After:** 17, 26. **Files:** `UI/shell/{Desktop,DesktopFrame}.svelte`, `UI/desktop/{xfce-catalog,xfce-registry}.ts`, `UI/desktop/components/`.
  - **Accept:** Render the live workspace, panel, window layout and supported controls through the trusted Svelte registry as the primary background. Only `PixelViewport` paints graphical window content. No full-desktop image or controls drawer substitute. Provide accessible Open, Cancel, Reconnect, Disconnect and display controls. Announce startup, consent, denial, unavailable, busy, interrupted, Off and disconnected states. Show Connected only after complete paint and View only where appropriate.
  - **Verify:** Try nested generated specs, previews, gallery publication, restored history and ordinary chat startup. None can start Desktop, save its pixels or inject an endpoint. Check keyboard navigation and recovery.
  - _Requirements: 1.1, 1.3, 2.1, 2.3, 2.6, 3.1, 3.3, 3.9, 4.5, 6.3, 7.2_

- [ ] 28. Switch the existing background without remounting chat.
  - **After:** 27. **Files:** `UI/shell/{Desktop,DesktopFrame}.svelte`, `UI/desktop/{geometry,geometry.test}.ts`.
  - **Accept:** Replace only the generated canvas column. Keep the mounted conversation, dock, picker, navigation and unsent draft. Fit actual frame dimensions, support actual size and fullscreen the whole workspace. Queue new generated views without taking focus.
  - **Verify:** Exercise all dock sizes, zoom, fractional scale, wide and portrait frames, scrolling, blank margins and fullscreen. Switch during an active reply. No new document, tab, second chat session or guest resize.
  - _Requirements: 3.2, 3.3, 3.5, 3.7, 3.8, 6.3_

- [ ] 29. Close the view-only lifecycle through reattachment.
  - **After:** 28. **Files:** `UI/app/{session,desktop-link}.ts`, `B/desktop_turn.rs`.
  - **Accept:** On cancel, disconnect, switch to Generated UI, history navigation or lost admission, invalidate callbacks, purge live desktop state and close the viewer. Return to existing sign-in on admission loss. Reattach explicitly with fresh authority, tree and viewport baselines. Do not stop desktop apps or reconnect automatically.
  - **Verify:** Preserve a draft and unsaved editor through a background switch and a silent cut. Blank within one second of notification, restore history blank and reject old epochs. A burst of desktop updates adds nothing to conversation parts, model context or saved history. Disconnect leaves only resident workspace charges.
  - _Requirements: 1.4, 3.1, 3.5, 3.7, 5.1–5.3, 6.3–6.4, 7.4, 8.1_

## Authorize input separately

- [ ] 30. Enforce the focus handshake and validate batches in the guest.
  - **After:** 29. **Files:** `B/{desktop_agent,desktop_input,desktop_wire}.rs`.
  - **Accept:** Require sealed and native control, current presented frame and explicit focus. Bind input to attachment, display and focus epochs. Validate every event before applying any in a batch of at most 32. Coalesce only adjacent motion. Release on gaps or overload.
  - **Verify:** Forge a control request, replay an old focus, submit an invalid final event, exceed the batch limit and revoke between validation and delivery. Rejected batches have no guest effect.
  - _Requirements: 3.8, 4.1, 4.2, 4.4, 4.5, 5.2, 5.4_

- [ ] 31. Implement X11 control and safe release.
  - **After:** 22, 30. **Files:** `B/{desktop_input,desktop_x11,desktop_workspace}.rs`.
  - **Accept:** Translate physical keys through guest XKB and inject approved events only via XTEST on the verified display. Track held keys and buttons. Reset only this viewer's presses. Require reliable reset on agent loss or remain view-only.
  - **Verify:** Exercise selection, drag, scroll, modifiers, guest repeat, downgrade and agent loss. No host input, stuck keys, unrelated key release or event on a successor.
  - _Requirements: 4.1–4.5, 5.1, 5.3, 5.4_

- [ ] 32. Implement consent-bound Wayland control.
  - **After:** 23, 30; dependency approval required. **Files:** `B/{desktop_wayland,desktop_eis,desktop_input}.rs`, `crates/op-grpc-bridge/Cargo.toml`, `Cargo.lock`.
  - **Accept:** Request RemoteDesktop keyboard and pointer devices only on explicit intent. Prove the same selected output, bind the mapped EIS region and transform pixels to logical coordinates. Never mix input transports. Bound pending consent, drop stale handles and preserve independent authorized viewing on input failure.
  - **Verify:** Deny one device, cancel a prompt, change mapping, revoke while dragging and close the portal. Cover fractional scale and rotation. No implicit control, alternate input, stale focus or clipboard request.
  - _Requirements: 2.6, 3.8, 4.1–4.5, 5.3, 5.4_

- [ ] 33. Make chat and desktop input mutually exclusive.
  - **After:** 31, 32. **Files:** `UI/shell/{Desktop,DesktopFrame,ChatDock}.svelte`, `UI/desktop/{input,input.test}.ts`.
  - **Accept:** Consume the initial focus gesture and wait for confirmation. Show Take control, Release and Escape. Map the actual CSS rectangle. Route overlay interactions locally, including captured drags. Release on blur, hide, interruption, resync or downgrade. No refocus or event replay.
  - **Verify:** Click and type in chat, wheel over a menu, drag into an overlay or margin and press Escape with the dock open. The first Escape releases without minimizing chat. Late native consent never steals focus.
  - _Requirements: 3.2, 3.3, 3.6, 3.8, 4.2–4.5, 5.4_

## Package and cover the integrated feature

- [ ] 34. Package the optional guest integration without installing a desktop.
  - **After:** 13, 31, 32; guest packaging approval required. **Files:** `G/{stage-agent.sh,desktop-agent.conf,units/desktop-agent.service,tests/desktop-image.sh}`.
  - **Accept:** Stage the agent, policy and supported adapter dependencies in an isolated offline guest build. Keep each adapter's dependencies independent of chat and the other adapter. Preserve installed packages, desktop defaults, session owner, boot and login policy. No autostart, shared cookie or live seed changes.
  - **Verify:** Cover Gnoppix, X11-only, Wayland-only, missing native libraries and chat-only fixtures. Reject incompatible boot configuration without rewriting it, including an enabled graphical service with LightDM masked for Off. Verify no viewer or agent is needed for Off.
  - _Requirements: 2.1–2.3, 2.5, 2.6, 6.1, 7.2, 8.1_

- [ ] 35. Exercise the real tracker, mount and both adapter boundaries.
  - **After:** 33, 34. **Files:** `B/{lib,desktop_integration_tests,tracker_hub_tests}.rs`, `F/fuse_desktop.rs`.
  - **Accept:** Add integration cases for two distinct disposable workspace identities and a denied case. Include lost receipts, cancellation, replay, expiry, owner replacement, revocation and cross-session handle swaps. Do not mint a substitute caller or edit live grants.
  - **Verify:** Require zero unauthorized starts, pixels and inputs, one winner, no stale claim, no pre-receipt output and no sensitive payload in shared state, logs, receipts, conversation history, model context or vectors.
  - _Requirements: 1.1–1.4, 2.3–2.6, 4.1, 5.1–5.4, 6.1–6.3_

- [ ] 36. Add bounded multi-container lifecycle and overload regressions.
  - **After:** 16–18, 25, 34. **Files:** `B/{desktop_capacity,desktop_integration_tests,desktop_policy}.rs`, `UI/shell/DesktopSettings.test.ts`.
  - **Accept:** Test mixed Off, never-opened, starting, viewing and disconnected workspaces. Cover cold bursts, one slow consumer, restart during shutdown, concurrent configuration changes, denied consent and late starts after Off.
  - **Verify:** Exercise one over each small fixture limit. Assert continued chat, prompt cancellation, no eviction, no double release and truthful stop state. No agent or streaming resources for Off; a disconnected workspace remains charged until verified exit.
  - _Requirements: 3.4, 5.1, 7.1–7.5, 8.1–8.3_

- [ ] 37. Add an opt-in real Chrome workflow for both display protocols.
  - **After:** 35, 36. **Files:** `UI/desktop/{browser-desktop.e2e,acceptance}.ts`, frontend `package.json` and lockfile only if separately approved tooling is needed.
  - **Accept:** Use a candidate UI build with authorized disposable guests. Begin with Gnoppix as installed; exercise the other protocol on a separate fixture. Drive existing admitted sessions, not injected application state. Cover editor input, overlays, switching, reconnect, lock, consent, revocation and history. Disable traces, screenshots and recording.
  - **Verify:** Encode the [V1 success criteria](requirements.md#v1-success-criteria): 1 s notification blanking, 10 s silent-loss cleanup, 30 s cold outcome and ≥19/20 warm paints within 3 s at 1920×1080, ≤40 ms RTT and ≥20 Mbit/s. Evaluate 100-character p95 ≤200 ms only from physical-input-to-visible-change samples. Missing evidence is unverified, never a pass from synthetic key timings.
  - _Requirements: 1.4, 2.1–2.6, 3.1–3.8, 4.2–4.5, 5.1–5.4, 6.3, 7.3–7.5_

- [ ] 38. Bind the reviewed frontend revision to the optional guest build.
  - **After:** 37; release configuration approval required. **Files:** `vendor/3tched-ui/source.pin.json`, `deploy/lib/golden/{ui-stage.sh,tests/test-ui-stage.sh}`, `G/tests/desktop-image.sh`.
  - **Accept:** Pin the reviewed external UI revision and locked inputs through the existing artifact path. Keep the original workspace entry, independently usable chat-only image and unchanged live installation. Packaging never sets per-container policy or grants.
  - **Verify:** Reject mismatched source or lock digests in isolated packaging tests. Exercise incompatible agent, mount, catalog and protocol through admission tests. No live seal, seed mutation, activation or service action.
  - _Requirements: 1.3, 2.1, 2.3, 3.5, 6.1, 6.2, 7.2_
