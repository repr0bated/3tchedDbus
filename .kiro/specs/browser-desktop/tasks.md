# Implementation Plan — Browser Desktop — V1

**Status: proposed for review.** Based on the [approved design](design.md) and
[numbered requirements](requirements.md). The first usable milestone is a live,
view-only XFCE background behind the current chat (task 21). Control comes later.
No separate Desktop page, new login, public listener or automatic connection.

## How to use this list

- Work one numbered task at a time. **After** lists prerequisites by task number;
  **Requirements** refers to acceptance criteria, not predecessor tasks. Start
  each change with the indicated regression case in its owning test module.
- **Verify** describes future checks, not results. Run checks only on owner
  request, using the [scoped commands](requirements.md#engineering-constraints-and-verification)
  and the named cases below. Use isolated fixtures, native GNU Rust and one
  Cargo process at a time. Record unrun checks as unverified.
- Approval of this list does not change grants, dependencies, guest images,
  lifetime policy, UI pins or release configuration. Obtain separate approval
  before those changes. No live identities, seals, service restarts or deployment.
- File roots: `P/` = `crates/op-plugins/src/`, `F/` = `crates/_3tched-fs/src/`,
  `B/` = `crates/op-grpc-bridge/src/`, `G/` = `deploy/workspace-desktop/`.
  `UI/` = `src/container-chat/` in the [pinned 3tched.com project](../../../vendor/3tched-ui/source.pin.json),
  **not** a second app in this repository. Desktop-specific modules below are
  new unless already present. Keep Rust tests beside their owners.

## Establish who may attach

- [ ] 1. Declare the sealed `browser_desktop.open` operation.
  - **After:** none. **Files:** `P/state_plugins/{browser_desktop,mod}.rs`.
  - **Accept:** Register through `PluginReg`. Declare one empty-object mutation, its bounded result and independent `cap.desktop.{view,start,control}@v1` checks. Make the sealed schema the only source for discovery and validation. No default grants or subsidiary exposure.
  - **Verify:** Exercise the generated operation declaration and argument validator. `{}` is valid; a display, target, SID1, input payload or unknown field is not. Carrier, start and control alone never satisfy view.
  - _Requirements: 1.1, 1.3, 2.1, 4.1, 6.2_

- [ ] 2. Preserve proof of the accepted browser stream through a TLS upgrade.
  - **After:** 1. **Files:** `F/{duplex,mounted}.rs`, `B/{tls_door,container_ui_door}.rs`.
  - **Accept:** Only the mounted `browser_carrier.browser_tls` accept branch can supply a private reference to its actual file description. Carry its permit and shutdown signal for the upgraded socket's full lifetime. Ordinary TCP and other streams have no such proof.
  - **Verify:** Contrast mounted and loopback requests with identical headers. Close the carrier during upgrade; the request loses authority and releases the permit. Existing chat and non-upgrade requests still work.
  - _Requirements: 1.1, 1.3, 1.4, 6.1_

- [ ] 3. Bind a prepared mounted call to that exact carrier.
  - **After:** 2. **Files:** `F/{fuse_duplex,fuse_fs,mounted,dispatch}.rs`, `B/runtime_fuse.rs`.
  - **Accept:** Extend prepared-call binding before the first write. Pin carrier, lease, mount, caller, operation ID, target and schema. Consume once; expire after five seconds or carrier close. Keep the binding out of JSON, logs and browser responses. Unsupported mount modes fail closed.
  - **Verify:** Swap two carriers on the same mount, substitute another mount or target, write before binding, replay, time out and close during binding. None may reach a guest effect. Retain the existing non-desktop bound-call behavior.
  - _Requirements: 1.2, 1.3, 2.4, 5.2, 6.2, 6.3_

- [ ] 4. Give the guest agent a restricted, pollable guard descriptor.
  - **After:** 3. **Files:** `F/{fuse_fs,fuse_desktop,mounted,dispatch}.rs`, `B/runtime_fuse.rs`.
  - **Accept:** Bind one separate guard FD to the prepared operation before submission. Support preparation acknowledgement, current authority decisions, wakeups and release only. Enforce rights at the mount. Process notifications independently of blocking write/`fsync`; account for each handle and buffer in the existing mount budgets.
  - **Verify:** Block receipt completion and prove a guard wake and cancellation still complete. Reject a second guard, guessed operation, receipt read, method write and carrier access. A retained duplicate cannot revive a closed binding. Exhaustion and cancellation return all charges.
  - _Requirements: 1.3, 2.4, 5.1, 5.3, 6.2_

- [ ] 5. Admit only the current human login and atomically claim its workspace.
  - **After:** 4. **Files:** `B/{lib,runtime,runtime_fuse,runtime_desktop}.rs`.
  - **Accept:** Require the bound call in `Runtime::call` and recheck committed WireGuard-bound SID1, principal, genesis, activation, anchor, scope, expiry, generation, schema, mount, native guest and carrier/view grants. Under tracker `Running`, reserve one slot per stable workspace. Release only by matching claim ID. Check view before exposing busy or availability.
  - **Verify:** Race two eligible opens and a late cancellation; one wins, the other is busy, the successor survives. Reject mismatched native process/namespace, expired or unanchored login, chatbot, subsidiary, host, unbound RPC and copied handles without disclosing occupancy.
  - _Requirements: 1.1, 1.2, 1.3, 2.1, 2.3, 2.4, 4.1, 6.2_

- [ ] 6. Revoke active claims without waiting for another operation.
  - **After:** 5. **Files:** `B/{runtime_desktop,desktop_authority,runtime_fuse,browser_route_generation}.rs`.
  - **Accept:** Arm route, identity, grant projection replacement, schema, expiry, mount and native-owner notifications before the final admission read. Serialize current-authority checks with invalidation. Freeze output on change; close on uncertainty or watcher loss. Remove control independently. Never activate new rights on an existing attachment.
  - **Verify:** Replace grants atomically, lose a watcher, expire an idle session, detach the mount and replace a generation while retaining its lifetime ID. Invalidate even with the root gate held. Deny old revisions; a control-only downgrade preserves view only while all other checks hold.
  - _Requirements: 1.2, 1.4, 4.1, 5.3, 5.4, 6.2_

- [ ] 7. Complete the tracked handoff without holding the execution gate open.
  - **After:** 6. **Files:** `B/{runtime,runtime_desktop,runtime_fuse,tracker_hub_tests}.rs`.
  - **Accept:** Dispatch bounded preparation only after `Running`. Accept an existing workspace or a submitted start job, not a promise of pixels. Bound preparation to two seconds. Activate only after `ReceiptCompleted`, matched door confirmation and a fresh authority check. Retain no execution lock or backend context. Reconcile uncertain outcomes by original operation/job instead of repeating startup.
  - **Verify:** Interrupt before `Running`, after submission and before receipt confirmation. A missing, failed or mismatched receipt yields no stream. Exercise an unrelated chat call while startup or a slow viewer is outstanding; neither holds the root gate.
  - _Requirements: 2.1, 2.4, 3.4, 5.1, 6.2_

- [ ] 8. Publish private lifecycle state and redact diagnostic paths.
  - **After:** 7. **Files:** `B/{runtime_desktop,mutation_engine,runtime_checkpoint,runtime_sled_ledger}.rs`.
  - **Accept:** Fold only permitted phase, disposition, correlation and reason into the caller's committed SHM before notification. Preserve the existing single receipt/ledger commit and Personal exclusions. Do not retain frames, titles, input, handles, secrets or payload digests in state, errors or tracing.
  - **Verify:** Exercise success, cancellation, denial and malformed data with distinguishable synthetic markers. Inspect permitted receipt fields, isolated subscribers and ledger/vector inputs; require no marker leakage, duplicate append or Personal entry.
  - _Requirements: 1.3, 5.3, 6.2, 6.3_

## Prepare a private, persistent guest workspace

- [ ] 9. Package the optional headless display and XFCE unit group.
  - **After:** 1; guest-image and package approval required. **Files:** `G/install-xfce.sh`, `G/units/{desktop.target,desktop-xvfb.service,desktop-xfce.service}`, `G/tests/desktop-image.sh`.
  - **Accept:** Extend offline preparation only. Define one on-demand, non-root 1920×1080×24 Xvfb screen, private XFCE session bus, existing user home and software display settings. Disable X TCP, disk framebuffers and host devices. Keep text boot, masked display managers and chat-only images. Do not seed a cookie or enable automatic login.
  - **Verify:** Add an offline layout test for a disposable prepared root and a chat-only root. Check fixed dependencies, non-root unit ownership, no boot activation and refusal of unsafe root paths. Never alter an accepted seed.
  - _Requirements: 2.1, 2.2, 2.3, 6.1_

- [ ] 10. Authenticate the guest door and transfer only the bound resource.
  - **After:** 4, 9. **Files:** `B/{bin/op-grpc-bridge,lib,desktop_agent}.rs`, `G/units/desktop-agent.service`, `G/desktop-agent.conf`.
  - **Accept:** Add a separate supervised guest process using the bridge's executable entry pattern. Restrict its private D-Bus interface to the packaged door service. Pin the unique bus peer and verify the guard against the agent's own mount. Accept only the guard and one end of a bounded local socket pair. Disable capture-process core dumps.
  - **Verify:** Reject another guest process, wrong FD types, cross-mount substitution, extra FDs and arbitrary addresses or commands. Losing the peer terminates attachment resources without stopping the workspace.
  - _Requirements: 1.2, 1.3, 2.2, 5.1, 6.1, 6.2, 6.3_

- [ ] 11. Start or reuse only the designated workspace.
  - **After:** 7, 10; Rust dependency approval required. **Files:** `crates/op-grpc-bridge/Cargo.toml`, `Cargo.lock`, `B/{desktop_agent,desktop_workspace,desktop_x11}.rs`.
  - **Accept:** Use `x11rb` and guest service-manager D-Bus. On `prepare`, check the designated unit, UID, invocation and X peer. Reuse an eligible session without requiring start. Otherwise require current start authority before submitting the fixed job. Generate private X authorization per workspace under `/etc/op-dbus/secrets/`; never trust ambient `DISPLAY`, bypass a lock or launch a shell.
  - **Verify:** Exercise warm view without start, cold open without start, missing package, wrong UID/socket, locked session and two opens during one job. Require zero unauthorized jobs and no alternate display. Retries reconcile the same pending job.
  - _Requirements: 2.1, 2.2, 2.3, 2.4, 4.1, 6.1_

- [ ] 12. Track guest readiness, lock transitions and workspace lifetime.
  - **After:** 11. **Files:** `B/{desktop_agent,desktop_workspace,desktop_x11}.rs`, `G/install-xfce.sh`.
  - **Accept:** Install the restricted agent unit and policy in the optional image. Require verified geometry, X extensions and XFCE window manager readiness. Watch job, owner, lock and X connection events. Lock/unlock fences old frames; ambiguous ownership closes the viewer. Reap only provably owned failed startup resources. A ready workspace outlives door and agent restarts.
  - **Verify:** Cancel before and after job acceptance, deliver a late ready event, change lock state, kill the door, then restart the guest. The first three cannot end an unrelated workspace or expose pre-lock pixels; native replacement requires new admission.
  - _Requirements: 2.2, 2.3, 2.4, 3.1, 5.1, 5.2, 5.3_

## Transport a live view through the existing door

- [ ] 13. Implement the bounded desktop record codec.
  - **After:** 4. **Files:** `B/{lib,desktop_wire}.rs`, `UI/desktop/{wire,wire.test}.ts`.
  - **Accept:** Implement matching Rust and TypeScript codecs for `3tched.desktop.v1` using the [display transport](design.md#display-transport-r3-r5) records. Check kind, direction, epoch, sequence, lengths and overflow before allocation. Limit complete messages to 64 KiB outbound and 4 KiB inbound; honor carrier bounds. Keep this framing separate from plugin arguments.
  - **Verify:** Use the same non-sensitive byte vectors in both languages. Cover fragmented carrier reads, truncated headers, size boundaries, wrong direction, wrap, unknown kinds, invalid tile dimensions and out-of-order input. Reject before effects.
  - _Requirements: 3.1, 3.4, 4.4, 5.2, 6.1, 6.2_

- [ ] 14. Restrict the WebSocket upgrade to the mounted workspace origin.
  - **After:** 2, 13. **Files:** `B/{container_ui,container_ui_door,desktop_socket,tls_door}.rs`.
  - **Accept:** Add only the guest `/api/desktop` upgrade. Require positive carrier provenance, the exact provisioned HTTPS origin and authority, HTTP/1.1 and the V1 subprotocol. Reject query parameters, identity headers and unsupported extensions. Apply framing protection and compatible same-origin CSP to all workspace entry documents. No `/desktop` page or new listener.
  - **Verify:** Reject loopback, missing configuration, embedded/foreign contexts, `null` or duplicate origins, wrong port, spoofed Host, credential fields and subprotocol mismatch before lookup. Test normal chat, asset loading and door shutdown with an upgraded connection.
  - _Requirements: 1.1, 1.3, 1.4, 3.5, 6.1_

- [ ] 15. Connect the door, mounted receipt and guest agent.
  - **After:** 8, 12, 14. **Files:** `B/{container_ui_door,desktop_socket,desktop_agent}.rs`, `F/mounted.rs`.
  - **Accept:** Discover the sealed method on the guest mount. Require compatible schema, guard support, agent and wire versions before preparation. Bind the call and guard, pass the agent its FDs, then submit `{}`. Verify the actual operation ID, target and terminal receipt before confirmation. Map denial, busy, unavailable and uncertain outcomes without leaking identity. Report startup progress and enforce the 30-second deadline from Open. Cancel every pending stage on disconnect.
  - **Verify:** Drop each peer during prepare and confirmation; supply a stale receipt and a late startup result. Only the matching live attachment can become active. A socket upgrade, local write or accepted start alone yields no pixels.
  - _Requirements: 1.2, 2.3, 2.4, 3.1, 5.1, 5.2, 6.2_

- [ ] 16. Capture changed tiles and the pointer inside the admitted guest.
  - **After:** 12, 13, 15; dependency approval applies to direct `png` use. **Files:** `B/{desktop_agent,desktop_x11,desktop_capture}.rs`, `crates/op-grpc-bridge/Cargo.toml`, `Cargo.lock`.
  - **Accept:** Subscribe to DAMAGE before the initial read, subtract damage before capture, batch reads and normalize stride, masks and endianness. Emit clipped 128-pixel tiles as fast PNG only when smaller than RGB24. Track cursor position and XFixes shape independently. Check the guard before capture and output; discard stale work. No polling, disk buffers or image logging.
  - **Verify:** Reconstruct a known display with right/bottom edges, stride padding, changing menus, cursor-only movement and damage during a full read. Revoke between read and send. Assert exact pixels in memory, no stale output and no repeated reads on a static screen.
  - _Requirements: 3.1, 3.2, 3.4, 5.3, 6.1, 6.3_

- [ ] 17. Bound frame delivery and detect silent disconnects.
  - **After:** 16. **Files:** `B/{desktop_capture,desktop_socket,desktop_agent}.rs`, `UI/desktop/{transport,transport.test}.ts`.
  - **Accept:** Allow one unpresented frame, up to 512 KiB uncredited data within the carrier budget and at most 30 dirty batches/s. Credit decoded tiles before frame end. Prioritize cancellation and liveness. Coalesce pending changes, pause input on 500 ms interactive lag and resync on a new epoch. Exchange two-second challenges with acknowledged replies; enforce eight-second round-trip expiry and cleanup within ten seconds.
  - **Verify:** Drive a full frame larger than the credit window, impossible credit, a blocked writer and a static image. With controlled clocks cut each direction separately. Require bounded storage, no deadlock, no false static timeout, and claim release without a final message.
  - _Requirements: 2.4, 3.1, 3.4, 4.3, 5.1, 5.3_

## Make the existing chatbot canvas the viewer

- [ ] 18. Decode and present complete, current frames only.
  - **After:** 13, 17. **Files:** `UI/desktop/{frames,frames.test,transport,transport.test}.ts`.
  - **Accept:** Validate tile bounds, declared image dimensions, coverage and base frame. Stage work offscreen; publish atomically only after `END` and all decodes. Overlay the cursor separately. Return credit during decode and send `PRESENTED` only after paint. On mismatch request a fresh epoch. Discard old decoder completions and destroy buffers on disposal.
  - **Verify:** Delay the last tile, insert overlapping tiles, corrupt a PNG, skip a delta base and finish an old decode after reconnect. No incomplete first frame, old image, premature connected state or stale acknowledgement may appear.
  - _Requirements: 3.1, 3.2, 3.4, 5.2, 5.3, 6.3_

- [ ] 19. Register a trusted view-only desktop surface and accessible controls.
  - **After:** 18. **Files:** `UI/shell/ChatCanvas.svelte`, `UI/canvas/registry/DesktopSurface.svelte`, `UI/desktop/{viewer,viewer.test}.ts`.
  - **Accept:** Extend the shell-owned json-render catalog and registry, not the model-facing catalog. Render a fixed spec with status, Open, Cancel, Reconnect, Disconnect and display controls. Start only on user activation. Show **View only** without control authority. Announce transitions, preserve visible focus and show Connected only after complete paint. Do not accept endpoints, credentials or automatic actions from specs.
  - **Verify:** Attempt a generated, nested and saved `DesktopSurface`. None can open, preview, save or publish it. Cover denied, unavailable, busy, connecting, starting, interrupted, disconnected and cancelled states and a recoverable return to the workspace.
  - _Requirements: 1.1, 1.3, 2.1, 2.3, 3.1, 3.3, 4.1, 6.3_

- [ ] 20. Switch backgrounds without remounting the conversation.
  - **After:** 19. **Files:** `UI/shell/{ChatCanvas.svelte,ChatCanvas.test.ts}`, `UI/canvas/registry/DesktopSurface.svelte`, `UI/desktop/{geometry,geometry.test}.ts`.
  - **Accept:** Replace only the generated canvas column with XFCE. Keep the same session, chat panel, floating dock, draft, active turn, picker and navigation. Fit the available area without the gallery width limit. Implement actual size, scroll, fullscreen on the whole workspace and exit. Store incoming generated views separately and offer **New UI available** without switching or stealing focus.
  - **Verify:** Exercise all dock sizes, zoom, device-pixel ratios, resize, scrolling and fullscreen. Test image edges and blank margins. Change backgrounds during an active reply and restore the latest generated view. No new document, tab, second chat session or guest resize.
  - _Requirements: 3.2, 3.3, 3.5, 3.7, 6.3_

- [ ] 21. Close the view-only lifecycle from Open through reconnect.
  - **After:** 15, 17, 20. **Files:** `UI/desktop/{viewer,viewer.test,transport}.ts`, `UI/shell/ChatCanvas.svelte`, `B/desktop_socket.rs`.
  - **Accept:** On cancel, explicit disconnect, switch to Generated UI, history navigation or loss of admission, invalidate callbacks, blank both buffers and close the viewer. Restore blank from browser history. Direct lost admission to existing sign-in; keep ordinary disconnect distinct. Explicit reattach repeats admission and gets a new full frame. Never stop the ready guest desktop or auto-reconnect.
  - **Verify:** Add a view-only lifecycle regression covering an unsaved editor, a chat draft, a background switch, silent loss and reattachment. Assert no old paint or input, blank within one second of notification, and no desktop startup from ordinary chat or reload.
  - _Requirements: 1.4, 2.1, 3.1, 3.5, 3.7, 5.1, 5.2, 5.3_

## Add separately authorized input

- [ ] 22. Enforce focus and input authority in the guest.
  - **After:** 6, 21. **Files:** `B/{desktop_agent,desktop_input,desktop_wire}.rs`.
  - **Accept:** Require a current control decision, complete presented frame and explicit focus handshake. Bind input to attachment, display, focus and sequence. Validate the entire batch of at most 32 events before injection. Reject invalid transitions, unknown keys, stale frames and out-of-range data. Release on gaps or overflow; coalesce only adjacent motion.
  - **Verify:** Send forged control requests as a viewer, duplicate or replay valid events, put an invalid event last, exceed the batch limit and revoke between validation and injection. No rejected batch can affect the guest.
  - _Requirements: 4.1, 4.2, 4.4, 5.2, 5.4_

- [ ] 23. Translate approved events and reliably release held state.
  - **After:** 22. **Files:** `B/{desktop_input,desktop_x11,desktop_agent,desktop_workspace}.rs`.
  - **Accept:** Map physical key codes through guest XKB and inject via XTEST only on the verified X server. Support modifiers, guest-owned repeat, movement, click, double-click, right-click, drag and bounded scrolling. Track held keys/buttons. Reset only held state on release, lock, revocation, loss or termination. On agent restart reconcile the same display or refuse control if reset cannot be proved.
  - **Verify:** Exercise text selection, dragging, a held modifier and button across downgrade, socket loss and agent death. Confirm no stuck input, no event in a replacement display, no host device use and continued authorized viewing after control-only loss.
  - _Requirements: 2.2, 4.2, 4.3, 4.4, 5.1, 5.3, 5.4_

- [ ] 24. Make chat and desktop input mutually exclusive.
  - **After:** 20, 23. **Files:** `UI/shell/{ChatCanvas,ChatDock}.svelte`, `UI/canvas/registry/DesktopSurface.svelte`, `UI/desktop/{input,input.test}.ts`.
  - **Accept:** Consume the initial focus gesture locally and wait for confirmation. Show **Take control**, **Release control** and the Escape hint. Map the actual CSS image rectangle without double-applying device scale. Route chat, picker, toolbar and navigation events locally before forwarding. Cancel captured drags over overlays. Release on blur, hide, interruption, resync or downgrade. No automatic refocus or event replay.
  - **Verify:** Click and type in chat during control, wheel over a menu, drag into an overlay or margin, and press Escape with the dock open. The first Escape releases without minimizing chat. Focus return, restored permission and closing a panel do not recapture input. Check keyboard-only access and reserved shortcuts.
  - _Requirements: 3.2, 3.3, 3.6, 3.7, 4.1, 4.2, 4.3, 4.4, 5.4_

## Cover the integrated feature

- [ ] 25. Add cross-identity and failure-path integration tests.
  - **After:** 8, 15, 23. **Files:** `B/{lib,desktop_integration_tests,tracker_hub_tests}.rs`, `F/fuse_desktop.rs`.
  - **Accept:** Exercise the real tracker, mount, guarded attachment and guest boundary with two distinct disposable workspace identities and a denied case. Include admission races, expiry, route replacement, mount loss, lost receipt, controller downgrade, late cancellation and stalled delivery. Fixtures must not edit live grants or mint a substitute caller.
  - **Verify:** Assert zero unauthorized pixels, inputs and starts; one winner and one completed receipt for a successful open; no dangling guard, cross-session state, private payload in diagnostics or blocked chat. Verify disabling support drains viewers without deleting workspaces.
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 2.3, 2.4, 3.4, 4.1, 5.1, 5.2, 5.3, 5.4, 6.1, 6.2, 6.3_

- [ ] 26. Add an opt-in Chrome workflow against the disposable guests.
  - **After:** 21, 24, 25. **Files:** `UI/desktop/browser-desktop.e2e.ts`, `UI/desktop/acceptance.ts`, frontend `package.json` and lockfile only if separately approved tooling is needed.
  - **Accept:** Use the candidate UI build in an isolated guest fixture without changing the release pin. Drive the real workspace through existing admitted browser sessions, not injected application state. Cover editor input, chat and picker isolation, incoming generated UI, reconnect, locked display, revocation, static transport cut, cancellation and history restore. Keep only redacted assertions and timing samples; disable traces, screenshots and recordings.
  - **Verify:** Assert unsaved text and the chat draft survive switching, no cross-identity content appears and chat works without desktop packages. Encode the [V1 success criteria](requirements.md#v1-success-criteria) in acceptance assertions: 1 s notification blanking, 10 s silent-loss cleanup, 30 s cold outcome, ≥19/20 warm paints within 3 s at 1920×1080, ≤40 ms RTT and ≥20 Mbit/s. Evaluate the 100-character p95 ≤200 ms criterion only from physical-input-to-visible-change samples; missing external evidence is unverified, never a pass from synthetic key timings.
  - _Requirements: 1.4, 2.1, 2.2, 2.4, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 4.2, 4.3, 5.1, 5.2, 5.3, 5.4, 6.3_

- [ ] 27. Bind the approved frontend revision to the optional guest build.
  - **After:** 25, 26; source-pin and release-configuration approval required. **Files:** `vendor/3tched-ui/source.pin.json`, `deploy/lib/golden/{ui-stage.sh,tests/test-ui-stage.sh}`, `G/tests/desktop-image.sh`.
  - **Accept:** Pin the reviewed external UI revision and matching locked inputs through the existing artifact path. Preserve the workspace entry point, independently usable chat-only image and unchanged live installation. Do not select or enable desktop authority at packaging time.
  - **Verify:** In isolated packaging tests compare source and lock digests, reject a mismatched pin and check chat-only and desktop-enabled artifact contents. Exercise absent agent, stale catalog, old mount and protocol mismatch through task 15's admission tests, not by inspecting files. No live seal, seed mutation, activation or service action.
  - _Requirements: 1.3, 2.1, 2.3, 3.5, 6.1, 6.2_
