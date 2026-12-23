# Linux desktop integration — V1 implementation plan

**Status: draft for owner review.** [Requirements](requirements.md) and [design](design.md) approved through `3b131c9d15`. No implementation, installation, grant or pilot result is implied by this plan.

**Goal:** Use 3tched from standalone Gnoppix XFCE to administer the authorized backend, control a local player and govern privileged changes in the running Linux installation.

**Architecture:** The container is the identity. The browser, confined app connector and protected executor use the same admitted login, but only the bridge resolves where an operation runs. The unprivileged session agent operates the player locally. The independent executor enforces policy even with the optional app package removed.

**Stack:** Rust, Cozo, 3tchedFS, D-Bus, rustls, SvelteKit/Vite and json-render's Svelte registry. Host services use runit; the standalone pilot uses login1, MPRIS and systemd.

## Execution rules and ownership

- Work one numbered task at a time after approval. **After** lists prerequisites; **Requirements** refers to [acceptance criteria](requirements.md#requirements). Start each task with its regression cases, keep tests with their owners and commit only that task's changes. Checkboxes track source work, not deployment or pilot acceptance.
- **Verify** describes cases to implement, not checks run. Run checks only on owner request, one Cargo process at a time, from the repository root. For example, `cargo test --locked --target x86_64-unknown-linux-gnu -p op-grpc-bridge --lib tracker_hub_tests` covers the tracker boundary, not the desktop pilot. Follow the [repository contract](../../../AGENTS.md) and the separate UI repository's rules.
- `B/` = `crates/op-grpc-bridge/src/`, `P/` = `crates/op-plugins/src/state_plugins/`, `F/` = `crates/_3tched-fs/src/`, `C/` = `crates/op-cozo-store/src/`, `L/` = proposed `crates/op-linux-desktop/src/`, `D/` = proposed `deploy/linux-desktop/`. New modules below are proposed source homes. `UI/` = `src/container-chat/` in the **separate [pinned 3tched.com repository](../../../vendor/3tched-ui/source.pin.json)**, not `vendor/kiroween-ui`.
- Declare each plugin contract once in Rust using closed types, `PluginReg` and the existing registry. Derive bindings and projection from the sealed declaration. No parallel proto, client method list, new public endpoint, change to `threetched` or host shell fallback. A missing dependency, stale seal or partially upgraded component must leave the affected operation unavailable.
- No live changes here. Grant publication, key provisioning, fixture preparation, UI pin changes, package installation, in-place hardening and releases require separate authorization. Never infer deployment from source. [Browser Desktop tasks 22–38](../browser-desktop/tasks.md) and physical hardware trust are outside this plan.

## Review focus

- A replaced browser connection cannot approve an old proposal by replaying its ID (6–8).
- A valid method grant cannot redirect a subsidiary or an identically named service to the host (3–5, 12).
- A second process on the same WireGuard peer cannot claim the app slot first (15–18).
- Concurrent offline disables must survive a stale acknowledgement and restart (17–18).
- A lost reply after release must not repeat the operation or attribute later state to it (9, 28–30).

## A. Browser chat and backend administration — no Linux agent required

**First pilot evidence, independent of service work:** on a separately authorized pilot, the standalone Gnoppix browser must receive a real text or canvas turn through `https://my.perspective.3tched.com/` without either package. Record redacted route and turn receipts and the committed non-subsidiary binding for `gnoppix-demo`. HTML, a test alias or successful TLS alone proves none of these. Report a setup mismatch rather than changing identity. This is not a request to operate the pilot.

- [x] 1. Cover the agent-free login and chat path.
  - **After:** none. **Files:** `B/runtime_fuse/browser_tests.rs`, `B/container_ui_door_tests.rs`, `B/chat_response_tests.rs`, `B/gateway_chat.rs`.
  - **Accept:** Exercise the original mounted `tls.login` handoff, current route and admitted chat turn through the existing door with no native slot, viewer or guest graphical session. Keep the existing turn usable when native control is unavailable.
  - **Verify:** Cover an active binding, missing/expired/unanchored/ambiguous bindings, route replacement and a native request without a provider. No second login, alternate route or desktop effect. Keep these regressions distinct from the real browser evidence above.
  - _Requirements: 1.1–1.3, 2.5, 5.1–5.2a, 6.3_

- [x] 2. Validate and publish resource grants with ordinary capabilities.
  - **After:** 1. **Files:** `B/grant_document.rs`, `B/bin/op-grants-materializer.rs`, `B/{interceptor,runtime}.rs`.
  - **Accept:** Implement the three closed `ResourceGrant` variants in [design §8](design.md#8-data-models) on canonical principal UUID entries only. Validate the entire document. Resolve effective strings and exact resource rows from one ready generation per decision. Preserve atomic `0600` publication, empty projection and readiness withdrawal on failure. Generation may expand `$ROOT.capabilities`, never resource rows.
  - **Verify:** Legacy absent field, empty field on groups, nested groups, duplicate pairs, invalid service/UUID, wildcard, wrong kind, interval boundaries, expired unrelated row, broken source, replacement and lost readiness. No prior bytes authorize work after failure.
  - _Requirements: 5.2, 5.5–5.6, 7.1a–7.1c, 7.7, 8.3–8.3b_

- [x] 3. Bind approved resources to the existing owner.
  - **After:** 2. **Files:** `C/{lib,identity_transactions}.rs`, `C/identity_transactions/desktop_resources.rs`, `B/{runtime_identity_owner,desktop_resources}.rs`, `P/identity_sled.rs`.
  - **Accept:** Add owner-scoped Cozo records separate from the sled: trusted host/service, one active installation and independent connector/executor roles with verifier references and monotonic policy/binding revisions. Route separately authorized provisioning, replacement and revocation through sealed owner operations with expected-revision checks. Only the executor binds a unit. Fence old decisions and channels on commit; replacing an installation invalidates both roles.
  - **Verify:** Race replacements, restart, revoke one role, remove the connector, replace the installation and attempt self-enrollment. No new principal, inherited approval, secret disclosure or execution grant. A label, socket or service name cannot establish a resource.
  - _Requirements: 1.1–1.2, 2.6, 5.5–5.7, 7.1b–7.1c, 8.3a–8.3b, 8.8_

- [x] 4. Resolve one immutable action before confirmation.
  - **After:** 2–3. **Files:** `B/{runtime,method_contract_admission,runtime_subsidiary,runtime_guest,runtime_platform,desktop_resources}.rs`.
  - **Accept:** Produce the private `ResolvedAction` in design §2 from the verified caller, origin, operation ID, seal, normalized arguments, one scope, resource and revisions. Check subsidiary status before accepting an explicit host route. Require the exact method capability plus `cap.service.host.access@v1` and its matching host/service row. Filter eligible choices before matching; preflight performs no provider I/O.
  - **Verify:** Each grant alone, guest/host name collision, inconsistent subsidiary binding, absent route, forged location, changed seal and multiple permitted scopes. No hidden target disclosure or guest-to-host fallback. Keep existing guest-only operations guest-scoped.
  - _Requirements: 2.3a, 4.5, 5.2–5.2a, 5.5–5.7, 7.1–7.1c, 7.7_

- [x] 5. Enforce that decision at every execution boundary.
  - **After:** 4. **Files:** `B/{runtime,runtime_platform,runtime_guest,mutation_engine,runtime_execution_delegation,identity_mcp,tracker_hub_tests}.rs`.
  - **Accept:** Carry the original action through `Runtime::call` and `call_owned`, including nested, delegated, UI and admitted chat calls. Revalidate after queueing and immediately before egress. Construct backends only after tracker `Running`. Require the initiating grants and intersect any delegate scope; link the delegated proof. Ensure the `mutation_engine.rs` service dispatch cannot bypass this decision. Refuse disruptive effects without the bound approval from 8.
  - **Verify:** Revoke while queued, replace a binding, lose a watcher, remove turn/JEV admission, switch origin and present a broader delegate. Assert zero provider effects on each refusal and no donated Malkovich authority.
  - _Requirements: 5.1–5.2a, 5.5–5.7, 7.1c, 7.4, 7.6–7.7, 8.3–8.5_

- [x] 6. Publish one private proposal for either request origin.
  - **After:** 4–5. **Files:** `P/ui_workspace_contract.rs`, `B/{ui_workspace_dispatch,runtime_publication,runtime_chat_conversations,mutation_engine}.rs`, `F/publication.rs`.
  - **Accept:** Preflight a disruptive request, reserve its effect ID separately from the proposal operation, and commit the exact action, impact, expiry and origin linkage to requester/session-private workspace state. Expose only the dedicated `SubscribeConfirmations` selection under `cap.ui.proposal.decide@v1`. End the tool interaction as pending and release execution and app reservations while waiting.
  - **Verify:** A chat tool and rendered action produce the same scoped proposal. No proposal in public, mixed, editable or model streams. Recheck ownership and authority on initial read, wake and after backpressure. No confirmation for inspection.
  - _Requirements: 4.5, 5.1a, 5.4–5.7, 7.4, 7.6, 7.10, 8.4_

- [x] 7. Bind the human decision to its live mounted carrier.
  - **After:** 6. **Files:** `P/ui_workspace_contract.rs`, `B/{tls_door,container_ui_door,runtime_fuse,ui_workspace_dispatch,identity_mcp}.rs`, `F/{mounted,remote_duplex}.rs`.
  - **Accept:** Declare human-only `gemma_brain.decide_ui_proposal({proposal_id, revision, decision})` returning disposition only. Bind the same-origin `MountedBrowser`, active private delivery, mount, sender, login generation and call-file operation ID on hosted and `CallerV1` paths. Exclude generic events and model tools. A replacement carrier needs fresh delivery and a new gesture.
  - **Verify:** Copied ID, fabricated header, forged JSON, generic invocation, different sender, stale subscription and switched carrier all fail; accepting never grants the target method. No trusted provenance from user input.
  - _Requirements: 5.1–5.2a, 5.5–5.7, 7.4, 7.6–7.7, 8.4_

- [x] 8. Complete the confirmation flow across both repositories.
  - **After:** 6–7. **Files:** **`3tched.com`** `UI/` shell, Svelte catalog, registry and decision handler; **`3tchedDbus`** `B/{gateway_chat,runtime_chat_conversations,ui_workspace_dispatch,runtime}.rs`.
  - **Accept:** Reserve the trusted confirmation component outside generated specs. Show scope, resource, action, effective arguments, expected impact and expiry. Send only the decision from an explicit gesture. Atomically consume once; re-admit the original action. Chat continuation requires original turn linkage and fresh JEV admission, otherwise require a fresh request. Never reissue an effect to resume chat.
  - **Verify:** Chat “yes”, generated event, missing shell, decline, expiry, logout, changed policy/arguments and two accepting tabs. One valid gesture permits at most one matching effect; a pending or accepted proposal is not success.
  - _Requirements: 2.3a, 4.5, 5.1a–5.1b, 5.6–5.7, 7.4, 7.6–7.7, 8.4_

- [x] 9. Separate receipt recovery from authorized state observation.
  - **After:** 5. **Files:** `B/{runtime_checkpoint,runtime_sled_ledger,mutation_engine,runtime_publication,method_receipt_audit}.rs`, `P/_3tched_fs.rs`.
  - **Accept:** Correlate by original operation, requester/session, scope, resource, binding and applicable owner generation. Merge only the changed child in private SHM before notifying. Fence immediately on loss and publish invalidation through the tracked path. Preserve the single `ReceiptCompleted`/ledger commit and recover proof via `_3tched_fs.get_receipt`, never a new receipt store. Reauthorize each disclosure.
  - **Verify:** Preserve siblings; reject delayed results and cross-session recovery. Distinguish offline before send, read timeout, conclusive refusal and possible effect with `outcome_unknown`. Duplicates consult the tracker without redispatch. No fabricated receipt, private payload in logs or Personal-mode ledger/vector entry.
  - _Requirements: 5.3–5.4, 5.7, 6.1–6.4, 7.8–7.10, 8.6, 8.9_

- [x] 10. Add the independent host service read.
  - **After:** 4–5, 9. **Files:** `P/{service,service/methods}.rs`, `crates/op-plugins/src/service_def.rs`, `B/{runtime_platform,runtime_guest}.rs`, `crates/op-runit-systemctl/src/dbus.rs`.
  - **Accept:** Declare read-only `service.inspect({name}) → ServiceStatus` with `cap.service.lifecycle.inspect@v1`. Validate `ServiceName`, scope and returned name. Use internal runit `Status` without lifecycle effects. Expose observed active state, substate and optional PID/uptime only. Distinguish proven in-scope absence from unreadable status.
  - **Verify:** Inspection alone cannot mutate. Test malformed names, absent and protected services, malformed/unknown provider data and an attempted guest redirect. No enablement, creation, readiness or health inference.
  - _Requirements: 7.1–7.3, 7.7–7.10_

- [x] 11. Migrate lifecycle status atomically across every consumer.
  - **After:** 9–10. **Files:** `P/{service,service/methods}.rs`, `crates/op-plugins/src/bin/op-guest-backend/service.rs`, `B/{runtime_platform,runtime_guest,mutation_engine,runtime_publication,method_receipt_audit}.rs`, generated consumers and **`3tched.com`** `UI/`.
  - **Accept:** In one compatibility change make `ServiceOperationOutput.status` optional in the Rust declaration, sealed result, host and guest serializers, folds, generated bindings and all chat/UI readers. Omit unauthorized process details before persistence, recovery or delivery. Preserve acceptance if a separate read fails. Coordinate compatible artifacts; refuse mismatched seals rather than synthesizing status or shipping half a migration.
  - **Verify:** Present, absent and contradictory status; start-only permission; inspection revoked before delivery; old consumer/seal; guest lifecycle round trip. An accepted mutation cannot disclose or manufacture an observation.
  - _Requirements: 5.4, 5.7, 7.1a, 7.3, 7.8–7.10, 8.10b_

- [x] 12. Constrain pilot lifecycle effects inside the runit provider.
  - **After:** 8, 10–11. **Files:** `crates/op-runit-systemctl/src/dbus.rs`, `P/{service,service/methods}.rs`, `B/{runtime,runtime_platform}.rs`.
  - **Accept:** Limit host pilot mutations to the approved `op-desktop-pilot` definition. Require the separate run or shutdown grant and one confirmation each. Reject argument overrides and `force=true` before dispatch. Start only an already enabled, supervised binding without creating a runlevel link. Stop orderly with `force=false`; never escalate. Preserve unrelated provider callers and guest behavior.
  - **Verify:** Disabled or replaced definition at execution, missing service, forced variant outside the UI, delayed stop, supervisor refusal and permission loss after confirmation. No enablement, forced kill or substitute. Follow acceptance with separately permitted inspection.
  - _Requirements: 7.1a–7.1c, 7.4–7.9_

- [x] 13. Deliver agent-free backend administration in chat and controls.
  - **After:** 8–12. **Files:** **`3tched.com`** `UI/` session, catalog, registry and shell; **`3tchedDbus`** `B/{container_ui_door,gateway_chat,ui_workspace_dispatch}.rs`.
  - **Accept:** Use mounted discovery for permitted services, identity containers, plugins, configuration and diagnostics. Filter before matching and use the five R2.3a labels. Offer only authorized actions. Show receipt and fresh observation separately, including differing state, denial, invalid input, unknown service, failure, stale and uncertain outcomes. Supply a visible response even if the model returns none.
  - **Verify:** No agent installed, inspection-only and mutation-only profiles, hidden resources, missing observation, stale grants and reconnect after a lost response. Preserve receipt references without leaking secrets or claiming health. Both origins use the same admission path.
  - _Requirements: 1.3, 2.3a, 2.5, 3.2, 4.5, 6.3–6.4, 7.1–7.10_

## B. Native applications — optional agent and connector

- [x] 14. Implement one bounded provider codec and signature input.
  - **After:** 5, 9. **Files:** `Cargo.toml`, `Cargo.lock`, `crates/op-linux-desktop/Cargo.toml`, `L/{lib,wire}.rs`, `crates/op-grpc-bridge/Cargo.toml`, `B/desktop_provider.rs`.
  - **Accept:** Add the Rust 2024 member with a shared transport-only library. Implement design §3 for `3tched.app.v1` and `3tched.executor.v1`: one unfragmented binary JSON object, strict role/state/sequence/epoch checks, depth 16, 64/16 KiB total and 4 KiB control limits, smaller method bounds prevailing. Use RFC 8785 bytes of `[subprotocol, sender, connection_epoch, kind, seq, body]` excluding only the outer signature. Preserve nested signatures, decimal 64-bit strings and unpadded base64url. Reuse declared payload types.
  - **Verify:** Fixed cross-binary proof/report/release vectors, reordered keys, `u64::MAX`, overflow, duplicate fields, noncanonical numbers/bytes, invalid UTF-8, role and epoch swaps, replay, exact limits and one byte over. Reject before allocating an unbounded body.
  - _Requirements: 2.1, 2.9, 3.2, 5.3, 5.6–5.7, 6.1, 8.3a–8.5_

- [x] 15. Bind both provider channels to the real door connection.
  - **After:** 14. **Files:** `L/transport.rs`, `B/{tls_door,container_ui_door,browser_route_generation,runtime_fuse,desktop_provider}.rs`, `F/{mounted,remote_duplex}.rs`.
  - **Mounted lifecycle:** Extend the sealed carrier contract in `P/browser_carrier.rs` for the private handoff and the owner settings contract in `P/identity_sled.rs` for attachment and revocation. Route these lifecycle operations through the same mounted admission and tracker, not a WebSocket dispatch API. Do not grant the standalone processes a mount. Only a previously admitted operation can send work down the channel.
  - **Accept:** Use rustls WebPKI with the root-owned distribution CA bundle and exact `my.perspective.3tched.com` SNI/SAN. Bind a tracked attachment to the live mounted TLS data descriptor, sender, lease, seal, binding and independently derived exporter. Provide single-use hosted and remote `CallerV1` handoffs. Enforce `challenge → proof → attached`; no slot before role verification. No browser upgrade into provider authority.
  - **Verify:** Untrusted issuer/time/name, valid leaf renewal, wrong peer, notices descriptor, stale mount, foreign handle, browser origin, protocol switch, lost login and logout. Bound upgrade and proof separately to five seconds each. One tab closing is not proof of logout.
  - _Requirements: 1.1–1.2, 2.1, 2.6–2.7, 5.1–5.2a, 5.6, 8.3a–8.3b_

- [x] 16. Verify the graphical agent before admitting the connector.
  - **After:** 3, 15. **Files:** `L/bin/{op-desktop-agent,op-desktop-connector}.rs`, `L/{session,connector}.rs`, `B/desktop_provider.rs`, `D/` local D-Bus policy and service definitions.
  - **Accept:** Keep consent in the unprivileged XFCE owner session. The confined non-interactive connector owns TLS, not the player bus. Pin the private D-Bus sender, kernel credentials, pidfd, executable, launcher and login1 session. Subscribe before initial reads and recheck active, unlocked session and seat. Bind the pinned connector proof to the fresh challenge, exporter, role, login generation, session epoch, consent and revocation revision. No key enrollment at connection time.
  - **Verify:** Wrong user first, same-UID impostor, elevated agent, shared bus ambiguity, forged consent, another channel's proof, session loss and a competing attachment. None can reserve or evict the rightful slot, learn choices or publish results. Loss closes the handoff.
  - _Requirements: 2.1–2.2, 2.6–2.10, 5.2–5.3, 6.2, 8.5_

- [x] 17. Make disablement durable without persisting permission.
  - **After:** 3, 14, 16. **Files:** `L/{connector,revocation}.rs`, `C/identity_transactions/desktop_resources.rs`, `B/{desktop_resources,desktop_provider}.rs`.
  - **Accept:** Implement the deny-only record and atomic write protocol in design §8 at `/var/lib/op-desktop-connector/revocation.json` (`0700` directory, `0600` file). The connector increments the local floor; the bridge increments the remote floor in Cozo. Fence first, merge by componentwise maximum, persist before acknowledging the exact pair and retain pending until matched. Permit off-state proof only for reconciliation, then close.
  - **Verify:** Concurrent offline disables, stale/duplicate acknowledgement, changed binding, counter exhaustion, torn or missing file, failed sync and restart on either side. No cached grants, app state, consent, success acknowledgement after write failure or restored access on reconnect.
  - _Requirements: 2.4–2.5, 2.7, 2.9, 5.4, 6.2, 8.8_

- [x] 18. Expose access state and enforce one live app operation.
  - **After:** 5, 9, 16–17. **Files:** `P/identity_sled.rs`, `B/{identity_sled_dispatch,desktop_provider,runtime,runtime_publication}.rs`, `L/{session,connector}.rs`, **`3tched.com`** `UI/` settings catalog and registry.
  - **Accept:** Add sealed owner settings for access observation and disablement independent of player authority; no remote enable. Display off, pending revocation, unavailable, inspection only or controllable from live consent and grants. Require fresh local owner consent and reconciliation to attach. Reserve one generation-bound operation nonblockingly before the runtime queue; release on every terminal or cancellation path. Bound waits by the earlier of the original deadline and 30 seconds; cancellation must interrupt a stalled read.
  - **Verify:** Simultaneous calls return `busy` for the second, lock/switch/logout and watch loss fence immediately, and old references stay invalid after reconnection. Neither disabling nor disconnecting terminates apps, chat, administration or OS protection.
  - _Requirements: 2.2–2.9, 5.2–5.4, 6.1–6.3, 8.7–8.8_

- [x] 19. Seal the six typed player operations.
  - **After:** 4, 14. **Files:** `P/{media_player,mod}.rs`, `crates/op-plugins/src/default_registry.rs`, `B/{method_contract_admission,desktop_provider}.rs`.
  - **Accept:** Declare `list`, `status`, `pause`, `play`, `raise`, `launch`, distinct `LaunchRef`/`InstanceRef`, typed results and closed `PlayerErrorCode` per design §8. Require `cap.desktop.native.read@v1` for reads and add `cap.desktop.native.control@v1` for effects. Enforce both for effects at discovery, admission and egress. Allow no streamed grant substitution.
  - **Verify:** Seal round trip and pinned declaration mismatch, extra fields, raw addresses/paths/commands, invalid references, duplicate actions, invalid labels, 64 choices versus overflow, control without read and streamed-only permissions. Unsupported bus members never become methods.
  - _Requirements: 2.3–2.3b, 3.1–3.5, 5.2–5.2a, 6.3–6.5_

- [x] 20. Discover eligible players and observe current state locally.
  - **After:** 16, 18–19. **Files:** `L/{session,player}.rs`, `L/bin/op-desktop-agent.rs`, `B/{desktop_provider,runtime_platform}.rs`.
  - **Accept:** Dispatch admitted `list` and `status` through the connector to the pinned agent. Resolve trusted installed choices and running MPRIS owners on the verified session bus only. Bind unpredictable references to the association, definition revision or unique owner and process epoch. Watch replacement and loss. Read only the five R6.5 properties individually; filter unrelated signals locally. Intersect trusted support with current grants and consent. No `GetAll`, implicit activation or event cache.
  - **Verify:** Missing bus, unsupported installation, installed but inactive, two eligible instances, owner replacement, foreign reference, manual playback change and a metadata-emitting player. No fallback bus, title, URI, artwork, executable or other user's choices in any output.
  - _Requirements: 2.8–2.10, 3.1–3.5, 4.3, 4.6, 5.4, 6.4–6.5_

- [x] 21. Operate the selected player without toggles or duplicate launches.
  - **After:** 20. **Files:** `L/{player,activation}.rs`, `B/{desktop_provider,runtime_platform}.rs`.
  - **Accept:** Recheck the pinned owner and current support before explicit `Pause` or `Play`; observe again and report already-satisfied state without a second effect. Use `Raise` only with `CanRaise`; return unconfirmed without focus evidence. For explicit open resolve existing instances first. For eligible absence only, call `StartServiceByName` for `org.gnome.Rhythmbox3` with flags zero, then verify the expected `org.mpris.MediaPlayer2.rhythmbox` process and session before issuing a fresh reference.
  - **Verify:** Repeated pause/play, unsupported raise, owner loss, shadowed activation file, ambiguous bus, missing MPRIS integration, stale launch reference and lost reply. No unsolicited launch, alternate executable, input replay or retry of an uncertain effect.
  - _Requirements: 3.3–3.5, 4.1–4.6, 5.1–5.7, 6.1–6.5_

- [x] 22. Connect native chat and controls to the same admitted operations.
  - **After:** 13, 18–21. **Files:** `B/{gateway_chat,identity_mcp,ui_workspace_dispatch,runtime_publication}.rs`, **`3tched.com`** `UI/` session, catalog, registry and player controls.
  - **Accept:** Project only permitted choices from the mounted schema. Identify scope before acting, clarify ambiguous targets and allow an explicit reversible action without another prompt. Render distinct typed errors and evidence-based results. Reconnect by refreshing authorization, recovering eligible proof and reading current state, not by resending an effect.
  - **Verify:** Chat and UI agree on manual resume, read-only status, busy, offline, absent player, ambiguous selection and unknown outcome. Neither streamed nor native input crosses scope. Local rendering and ordinary input remain independent of model and network availability.
  - _Requirements: 2.3–2.3b, 3.1–3.5, 4.1–4.6, 5.1–5.7, 6.1–6.5_

- [x] 23. Package the optional desktop integration for Gnoppix.
  - **After:** 16–22. **Files:** `D/` agent packaging, XFCE startup, connector unit, bus policy and activation allowlist; `crates/op-linux-desktop/Cargo.toml`.
  - **Accept:** Build `op-desktop-agent` and `op-desktop-connector` for the approved amd64 glibc baseline. Deliver them together in the opt-in `op-desktop-agent` Debian package with authenticated repository metadata. Keep it off by default. Separate service storage, secrets and settings per design. Removal invalidates app access without changing the executor, host inventory or guest overlay.
  - **Verify:** Package contents, owner/modes, wrong architecture, missing verifier, disabled first launch and removal/reinstall. No bundled private keys, automatic consent, privileged app process or hidden desktop.
  - _Requirements: 1.3, 2.2, 2.5, 2.8–2.10, 4.4, 8.5, 8.8_

- [x] 23a. Carry the desktop mount's operations to its identity over gRPC.
  - **After:** 23. **Files:** `L/{mount,wire}.rs`, `L/proto/remote_mount.proto`, `L/build.rs`.
  - **Accept:** A remote executor implements 3tched-fs's `LocalExecutor`, so the mount keeps the existing `Local` route and its receipt checks unchanged. The identity's sealed view is replicated, checked by content hash and pinned. Publication open, wait and query, grant checks, calls, progress and cancel travel as typed gRPC requests on one connection, proven once by a perspective-key proof bound to its exporter (subprotocol `3tched.mount.v1`). A connection the door no longer admits proves again before the request is repeated once. Duplex opens and prepared descriptors keep the trait's refusals. Failures keep their call-error kinds, and a call lost in transit is outcome-unknown with its operation id. The mount keeps no catalog or state of its own.
  - **Verify:** Calls, grants, progress and publications reach the identity's side unchanged. A proof under another key, another connection's exporter or another challenge never attaches. A view that fails its content hash is not kept. Nothing is cached across connections.
  - _Requirements: 2.9, 3.2, 4.4, 5.1–5.4, 8.3_

- [x] 23b. Serve the mount through the identity door.
  - **After:** 15, 23a. **Files:** `B/{container_ui_door,tls_door,desktop_provider}.rs`, `B/mount_door.rs`, `P/browser_carrier.rs`, `L/{mount,wire}.rs`, `F/dispatch.rs`.
  - **Accept:** The mount attaches like the connector through the carrier's own `browser_carrier` steps: challenge, exporter-bound proof under the identity's own perspective binding (no installation or role binding), bridge verification and a ledgered receipt. It holds no provider slot. The door serves the remote mount service only to an attached mount connection and forwards each request on its own `BindCurrentContainer` bus connection. Every other connection is refused.
  - **Verify:** Unattached, replayed, cross-connection, other-identity and expired attachments are refused. Calls run under the container's current grants and appear on the ledger. Logout and generation replacement end the mount.
  - _Requirements: 2.9, 5.1–5.4, 7.1, 8.3_

- [ ] 23c. Mount the identity on the Gnoppix box.
  - **After:** 23, 23b. **Files:** `D/` mount unit, settings and package contents.
  - **Accept:** The opt-in package adds a supervised mount of `/run/mounts/3tchedFS` and `/run/mounts/threetched` from the identity door, off until configured, under the connector account that holds the perspective key. The owner can read the mounts and call through them; nobody else can. Removal unmounts and leaves the executor, host inventory and guest overlay alone.
  - **Verify:** Mount contents match the container's, a local call is ledgered on antix1, an unreachable door leaves the desktop usable, and removal and reinstall start detached.
  - _Requirements: 1.3, 2.8–2.10, 4.4, 8.5, 8.8_

## C. Managed Linux — mandatory for V1, independent of the app package

- [ ] 24. Seal the four fixed-target local system operations.
  - **After:** 3–5, 9. **Files:** `P/{linux_desktop,mod}.rs`, `crates/op-plugins/src/default_registry.rs`, `B/{method_contract_admission,runtime_platform,desktop_resources}.rs`.
  - **Accept:** Implement the exact R8.10 `{}` inputs, four primary grants, typed errors and `EnforcementState`, `LocalServiceState`, `LocalServiceAction` results. Require the matching guard or installation-unit row and executor revision. Only `gnoppix-local-pilot.service` is eligible. No mutation result includes process details. Keep dispatch closed without an admitted executor.
  - **Verify:** Isolate the two reads, then combine them; neither permits start/stop. Reject extra unit, machine, arguments, force, arbitrary verb, host grant or native grant. Missing evidence cannot produce `managed=true`.
  - _Requirements: 5.5–5.7, 7.8, 8.1, 8.3–8.3b, 8.10–8.10b_

- [ ] 25. Define the protected installation baseline and recovery boundary.
  - **After:** 24. **Files:** `D/managed/` package policy, signed baseline manifest, maintenance and recovery inputs; `L/baseline.rs`.
  - **Accept:** Target the existing `gnoppix-dev` installation in place. Bind reviewed package versions, owners, digests, permissions, ACLs, privileged entry points and unit dependencies to the approved policy revision. Require independent recovery and authorized maintenance before any lockdown. Cover every interactive account and app under R8.2, remove inherited elevation and stale sessions during authorized maintenance, and preserve ordinary user operations. Never derive the trusted baseline from the evaluated system.
  - **Verify:** Reject unrestricted/cached sudo, `su`, direct root login, alternate polkit, privileged groups/sockets, unsafe setuid or file capabilities, package and management bypasses, writable definitions, ancestor directories, hooks, audit or policy files. Unknown privilege paths block management. No policy change through optional app installation.
  - _Requirements: 8.1–8.2, 8.5, 8.7–8.9_

- [ ] 26. Implement independent boot enforcement and fresh signed evidence.
  - **After:** 14–15, 24–25. **Files:** `L/bin/op-linux-executor.rs`, `L/{guard,baseline,transport}.rs`, `B/{desktop_provider,desktop_resources}.rs`, `D/managed/` service policy.
  - **Accept:** Start the confined executor with the OS, no execution channel before login. Authenticate the executor and bridge against preprovisioned role keys on the live channel. Arm watches before evaluating effective credentials, files, sessions and loaded systemd definitions per design §5. Discard raced scans. Bind signed evidence to challenge, boot epoch, baseline digest, revision, generation and reason classes. Expire at 30 seconds or earlier authority loss; re-evaluate before every release.
  - **Verify:** Boot offline, stale/foreign report, wrong role, changed baseline, system-bus owner loss, unreadable input, watcher overflow, reboot and agent removal. Withdraw management and dispatch on uncertainty while OS restrictions remain active. No raw inventory or reusable evidence in chat.
  - _Requirements: 2.1, 5.6–5.7, 8.1–8.3b, 8.5–8.8_

- [ ] 27. Restrict local service reads and effects to the fixed systemd unit.
  - **After:** 24–26. **Files:** `L/{guard,systemd}.rs`, `D/managed/` system-bus and polkit rules, `B/runtime_platform.rs`.
  - **Accept:** Pin the local `org.freedesktop.systemd1` owner and exact loaded unit. Expose separately authorized inspection. Implement only protected `StartUnit` and `StopUnit` with a fixed non-replacing job mode and verified non-escalating stop policy. Keep effects inaccessible except through the consumed release in 28. No alias, enablement, transient unit, restart, reload, kill, host runit or guest provider.
  - **Verify:** Missing supervisor/unit, replaced drop-in, pending reload, unsafe dependency, auto-restart or forced-stop escalation, unauthorized caller and delayed stop. A job acknowledgement means accepted only. A similarly named backend remains untouched.
  - _Requirements: 5.5–5.7, 7.8, 8.2, 8.5, 8.10–8.10b_

- [ ] 28. Release exactly one approved local change.
  - **After:** 8–9, 26–27. **Files:** `B/{runtime,desktop_provider,desktop_resources,runtime_checkpoint}.rs`, `L/{guard,systemd}.rs`.
  - **Accept:** Require the human confirmation plus an independent affirmative policy decision over the exact `ResolvedAction`; enforce approver separation when required. Never use host PAM as proof on Gnoppix. After `Running`, prepare without effect, obtain fresh checked readiness and a one-use challenge, then serialize grant/revision revalidation and release consumption against revocation. Sign the release for that channel and deadline. Verify and consume locally before the supervisor call. Treat release sent as possible effect.
  - **Verify:** Decline, expired or reused approval, changed arguments, changed installation, replacement after confirmation, crossed challenges, direct executor request, disconnect at each transition, crash after consumption and lost reply. At most one effect; no durable executable ticket, offline queue or automatic replay.
  - _Requirements: 5.1–5.7, 6.1–6.4, 7.4, 7.6–7.10, 8.3–8.9, 8.10a_

- [ ] 29. Show managed status and governed outcomes without conflating scopes.
  - **After:** 13, 24, 26–28. **Files:** `B/{runtime_publication,ui_workspace_dispatch,gateway_chat}.rs`, **`3tched.com`** `UI/` session, catalog, registry and local system controls.
  - **Accept:** Display **Local Linux system** independently of **Local Linux desktop** and **Backend host**. Distinguish stale/unavailable evidence, local denial, backend denial, rejected approval, accepted job and confirmed result. Correlate permitted requester, executor, decision, resource and receipt. Confirm only after authorized inspection of the same revision. Never attribute outside changes to 3tched.
  - **Verify:** Ambiguous pilot service request, independent grant profiles, agent absent, expired evidence, denied inspection, contradictory readback, late old-executor reply and reconnect after uncertain release. Preserve private state boundaries and visible explanations for both origins.
  - _Requirements: 2.3a, 4.5, 5.3–5.7, 6.1–6.4, 7.8–7.10, 8.1, 8.6–8.10b_

- [ ] 30. Package the executor separately and cover the complete isolation matrix.
  - **After:** 23, 25–29. **Files:** `D/managed/`, `D/` Debian packaging and artifact manifests, `crates/op-linux-desktop/tests/`, `B/{tracker_hub_tests,container_ui_door_tests}.rs`.
  - **Accept:** Package `op-linux-executor` with the signed managed baseline independently of the app package. Record source commit, target, package digests and compatible seals for both packages. Use `cargo build --locked --release --target x86_64-unknown-linux-gnu -p op-linux-desktop --bins` for authorized artifact production in the matching isolated build environment. Protect policy removal and recovery behind separate authority. Keep all three binaries out of the host release inventory.
  - **Verify:** Add cross-boundary regressions for absent/incompatible packages, optional package removal and reboot, denied guard removal, same-name guest/host/local targets, distinct identity references, replacement during an outstanding call and tracker/Personal-mode isolation. Host-only administration and local enforcement must not depend on the app package. Missing approvals must leave privileged dispatch closed.
  - _Requirements: 1.3, 2.3a–2.3b, 2.5, 5.1–5.7, 6.1–6.4, 7.1a–7.1c, 7.10, 8.1–8.10b_

## Acceptance boundary

The [pilot scenarios](requirements.md#acceptance-scenarios) and [design evidence](design.md#9-testing-strategy-and-release-boundaries) remain authoritative. Source completion does not prove a browser turn, a visible Rhythmbox launch, live grants, safe supervisor fixtures or OS lockdown. Use separately approved profiles and redacted receipts. Keep the subsidiary regression separate from the non-subsidiary demo. Only current guard evidence permits the separately authorized fixed-unit trial; any denial-path failure withdraws that trial. Neither browser administration nor player control alone satisfies V1.
