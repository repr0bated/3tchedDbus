# Browser Desktop Hybrid `json-render` SpecStream Handoff

Updated: 2026-12-23 (America/New_York)
Branches: `gb69-json-render-desktop` in both `/workspace/gb69-desktop/3tchedDbus` and `/workspace/gb69-desktop/3tched.com` (local branches; `/srv/git/*` bare repos on `antix1` were not mutated, only this handoff file was synced).

## Status: ALL MILESTONES COMPLETE & DEPLOYED TO `Gnoppix`

### Milestone 1 — Backend (`Malkovich`) [COMPLETE]
- Local commit: `6c9100fc` on branch `gb69-json-render-desktop`
- Files:
  - `crates/op-grpc-bridge/src/desktop_wire.rs` — Added `Display::Patch` (`0x0008`) and `Tab::Action` (`0x0109`) to `3tched.desktop.v1`.
  - `crates/op-grpc-bridge/src/desktop_stream.rs` — Live `:0` XFCE/X11 inspector (`xrandr`, `wmctrl`, `xprop`), persistent `TerminalPane` runner, bounded JPEG `PixelViewport` snapshots (`import -window <wid>`), minimal RFC 6902 JSON Patch differ, and typed `CatalogAction` executor.
  - `crates/op-grpc-bridge/src/desktop_workspace.rs`, `desktop_agent.rs`, `desktop_socket.rs` — Wired `stream::run_agent` into `retain()` after guard activation and bridged `TAG_PATCH`/`TAG_ACTION` over the admitted Unix socketpair.
  - `crates/op-grpc-bridge/src/identity_mcp.rs` — Fixed pre-existing `simd_json::OwnedValue -> serde_json::Value` compile error.
  - `.kiro/specs/browser-desktop/{design.md,tasks.md}` — Recorded hybrid `json-render` SpecStream addendum and task 39.
- Tests: `cargo test -p op-grpc-bridge --lib desktop_` — **76 passed, 0 failed**.
- Release build: `cargo build --release -p op-grpc-bridge --bin op-grpc-bridge` — **exit 0** (189M, BuildID `69781843ed9a62518cdd6e9dd8ba5a9c7e55d374`, box glibc 2.41 <= Gnoppix glibc 2.43).

### Milestone 2 — Frontend (`3tched.com`) [COMPLETE]
- Local commit: `35987bd` on branch `gb69-json-render-desktop`
- Files:
  - `src/container-chat/desktop/wire.ts` & `app/desktop-link.ts` — Added `patch` (`0x0008`), `action` (`0x0109`), `attachSpec`, `sendAction`, and blank-on-disconnect.
  - `src/container-chat/desktop/xfce-catalog.ts`, `action-context.ts`, `xfce-registry.ts`, `xfce-catalog.test.ts` — Zod-pinned `xfceCatalog` (`DesktopWorkspace`, `DesktopPanel`, `DesktopWindow`, `TerminalPane`, `PixelViewport` + 7 actions) and `applyDesktopPatches`.
  - `src/container-chat/desktop/components/{DesktopWorkspace,DesktopPanel,DesktopWindow,TerminalPane,PixelViewport}.svelte` — Svelte 5 `@json-render/svelte` components.
  - `src/container-chat/shell/DesktopFrame.svelte` — Renders `<JsonUIProvider><Renderer {spec} registry={xfceRegistry} /></JsonUIProvider>`.
- Tests & build: `npx vitest run src/container-chat/desktop` — **2 files / 10 tests passed**; `npm run build:container` — **exit 0** (`2.BOhOwVbS.js`).

### Milestone 3 — `Gnoppix` Deployment & Live Verification [COMPLETE]
- Backups saved inside `Gnoppix` at `/root/gb69-backup/{op-grpc-bridge,op-browser-ui}`.
- Deployed `/usr/local/libexec/op-dbus/bin/op-grpc-bridge` and `/usr/local/share/op-browser-ui` inside `Gnoppix` and restarted `op-grpc-bridge.service` (host `antix1` services untouched).
- Verified:
  - `op-grpc-bridge.service` in `Gnoppix` is `active (running)`.
  - `https://127.0.0.1:8443/` (`Host: my.perspective.3tched.com`) returns `HTTP/2 200` with intact CSP (`connect-src 'self' wss://my.perspective.3tched.com;`) and new bundle `2.BOhOwVbS.js` containing all 5 `xfceCatalog` components.
  - Live cold-launch of `desktop-workspace.service` in `Gnoppix` verified `xrandr --current` (`1920x1080`), `wmctrl -d` (4 workspaces), `wmctrl -lGx` (`gnoppix-welcome` + launched `xfce4-terminal` `0x01000003`), `xprop _NET_ACTIVE_WINDOW`, hybrid `PixelViewport` JPEG capture (`7.2K`, `640x378`), `wmctrl -i -c` close, and clean teardown back to `inactive` with `0` lingering `loginctl` sessions.

## Exact Next Step
- Open `https://my.perspective.3tched.com/` from Jeremy's browser on WireGuard/WARP and click Desktop to cold-launch `Gnoppix` and interact with the live `json-render` SpecStream desktop.
- Optional: merge/push local branches `gb69-json-render-desktop` from `/workspace/gb69-desktop/{3tchedDbus,3tched.com}` once reviewed.

### Milestone 4 — Fix `desktop-agent` 2s Prepare Exit (`Link::monitor` / `workspace_lost`) [COMPLETE]
- Root cause of 11:27:22 PM ET (`04:27:22Z`) 2-second exit:
  - Host `op-grpc-bridge` on `antix1` logged `BeforeEffect desktop preparation refused` 60ms after `desktop-agent.service` started (`04:27:22.430Z`), while `desktop-agent.service` waited out its full 2s `receive()` timeout (`04:27:24.354Z`) without receiving `Attach`.
  - Live D-Bus tracing inside `Gnoppix` proved `systemd` emits two `PropertiesChanged` signals on `desktop-agent.service` 0.1–0.2ms after `JobRemoved("done")` while the unit is healthy (`ActiveState=active`, `SubState=running`). `Link::monitor` in `desktop_agent_bus.rs` treated any `changes.next()` signal as fatal (`bail!("guest service changed")`) without re-checking `self.check(guest)`, aborting `handoff()` before `Attach` completed.
  - `workspace_lost` had the same blind break on `guest.system.unique` `PropertiesChanged` signals for `desktop-workspace.service` / session scope.
- Fix:
  - `crates/op-grpc-bridge/src/desktop_agent_bus.rs` — `Link::monitor` now revalidates `self.check(guest)` on systemd `PropertiesChanged` signals before bailing, and `workspace_lost` revalidates `ActiveState == "active" && SubState == "running" && job.0 == 0` on systemd `PropertiesChanged` signals.
  - `crates/op-grpc-bridge/src/desktop_agent.rs` — Added door-side `tracing::warn!(error = %err, "desktop door handoff failed")` in `handoff()` so future preparation failures are visible in `journalctl -u op-grpc-bridge.service`.
  - Cleaned stale `/tmp/.X0-lock` and `/tmp/.X11-unix/X0` in `Gnoppix`.
- Verification:
  - `cargo test -p op-grpc-bridge --lib desktop_` — **76 passed, 0 failed**.
  - `cargo build --release -p op-grpc-bridge --bin op-grpc-bridge` — BuildID `6621544b9e55d64ea37adba4bd902c689ac339d2`.
  - Deployed to `Gnoppix`, `op-grpc-bridge.service` active, `desktop-agent.service` and `desktop-workspace.service` cleanly `inactive`, `0` lingering `loginctl` sessions, no stale `X0` lock/socket.

### Milestone 5 — Fix `handoff()` `Prepare` Deadline Starting Before `Pending -> Prepare` [COMPLETE]
- Root cause of 12:44:51 AM ET (`05:44:51Z`) `error=deadline has elapsed`:
  - `desktop_socket.rs` computed `agent::prepare_deadline(opened)` (`opened + 2s`) **before** `call.submit_until(&flag)` completed host-side FUSE/Cozo admission on `antix1`.
  - Host `runtime_desktop.rs:329` starts its own 2-second `PREPARE` timeout only at `Open::prepare()` (`binding.prepare()`, when `guard` transitions `Pending -> Prepare`). Because host admission took ~1.97s, only **18 ms** remained on the guest's 2-second `deadline` when `StartUnit("desktop-agent.service")` ran (`05:44:51.563Z` -> `05:44:51.581Z`).
- Fix:
  - `crates/op-grpc-bridge/src/desktop_agent.rs` & `desktop_socket.rs` — `handoff()` now takes `opened: Instant`, waits for `DesktopPhase::Pending -> DesktopPhase::Prepare` (bounded by `opened + 30s`), and starts the 2-second `prepare_deadline(Instant::now())` **once `Prepare` actually begins**, matching the host's `PREPARE` window.
- Verification:
  - `cargo test -p op-grpc-bridge --lib desktop_` — **76 passed, 0 failed**.
  - `cargo build --release -p op-grpc-bridge --bin op-grpc-bridge` + `strip --strip-debug` — BuildID `ac445369bb0e63829909dbdee2ca6b1393539396` (179M).
  - Deployed to `Gnoppix`, `op-grpc-bridge.service` active serving `HTTP/2 200`, `desktop-agent.service` cold-start measured at **390 ms** (comfortably inside the full 2,000 ms `Prepare` budget), left cleanly in `Inactive` state (`0` lingering `loginctl` sessions).

### Milestone 6 — Fix Host `browser_desktop.open` `method_outcome_unknown` (Ledger Tail Fold + Snowball Pin) [COMPLETE]
- Local commit: `2de08573` on branch `gb69-json-render-desktop`
- Root cause of 12:57:52 AM ET (`05:57:52Z`) `kind=Unknown method_outcome_unknown` / `desktop door handoff failed error=attachment closed`:
  - `Prepare`, `Attach`, and `StartUnit("desktop-workspace.service")` all succeeded on `Gnoppix` (Xorg `:0` + Xfce booted cleanly).
  - Host `op-grpc-bridge` on `antix1` was still running release `81f5a9a51da1-575` (installed Dec 22 20:46 ET, 13 min before commit `0bd9df31` `fix(snowball): fold the restart tail with each line's stored edge`).
  - On startup at 20:47 ET (`01:47:30Z`), release 575 failed to fold the ledger tail at event `7206` (`snowball edge does not match its record, cause or chain`), leaving in-memory `self.heads[(Gnoppix, "browser_desktop")]` stuck at checkpoint event `1069` (`{"mode":"off","revision":0,"phase":"unknown"}`) while committed SHM held event `8047` (`{"mode":"on_demand","revision":1,"phase":"inactive"}`).
  - Every `browser_desktop` read logged `committed SHM differs from the durable bridge state`, and `browser_desktop.open` failed inside `complete_operation_with_updates -> commit_with_updates -> raw_state` (`core_state_commit.rs:32`: `committed raw state differs from durable bridge record`), causing `runtime.rs:1891` to return `kind=Unknown method_outcome_unknown` and drop the live `Open` attachment 3 ms after `Starting desktop-workspace.service`.
  - Deploying `0bd9df31` unfolded all 2,383 tail events cleanly, then hit `Error: state schema pin mismatch for snowball` because scope `29858abd...` (`54291774...`) had its latest `snowball` publication at event `6952` with pre-signature contract hash `64ce8e13...` while the current `snowball` contract (adding optional `seal_signature` + `comment_seal` in `a65b698f..be2b591e`) is `b1fe9bf0...`.
- Fix:
  - `crates/op-grpc-bridge/src/core_persistence.rs` — Added `SNOWBALL_PRE_SIGNATURE_CONTRACT` (`64ce8e13...`) -> `SNOWBALL_SIGNED_CONTRACT` (`b1fe9bf0...`) to `pin_schema`'s `persisted_projection` allowlist (same pattern as `tunnel`, `chat_response`, `project`, `model_registry`).
  - Deployed stripped release binary (BuildID `f7a979e877882678e3f1f2019dc55c1a173a556f`, 179M) to `antix1` at `/usr/local/libexec/op-dbus/releases/2de08573-576/bin/op-grpc-bridge` (keeping `81f5a9a51da1-575` intact for rollback), atomically swapped `/usr/local/libexec/op-dbus/bin/op-grpc-bridge`, and restarted `op-grpc-bridge`.
- Verification:
  - `cargo test -p op-grpc-bridge --lib desktop_` — **passed (exit 0)**.
  - `cargo build --release -p op-grpc-bridge --bin op-grpc-bridge` — **exit 0** (stripped to 179M, BuildID `f7a979e877882678e3f1f2019dc55c1a173a556f`).
  - `antix1` startup log (`06:22:45Z` / 1:22:45 AM ET): `bridge Snowball ledger tail after the checkpoint folded into derived state after=6615 folded=2383`, `authenticated bridge owners are ready addr=127.0.0.1:8090 plugins=82`, `/run/opdbus/runit-ready/op-grpc-bridge` present, zero `committed SHM` / `schema pin mismatch` / `tail could not be folded` errors.
  - `Gnoppix` cleaned up: `desktop-workspace.service` `inactive`, `desktop-agent.service` `inactive`, `op-grpc-bridge.service` `active`, `/tmp/.X0-lock` and `/tmp/.X11-unix/X0` removed.
