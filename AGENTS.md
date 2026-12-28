# AGENTS.md

This file provides guidance to the AI agent when working with code in this repository.

## Mandatory skill preload — every agent and model

At the start of every session, before any analysis, planning, edits, or subagent work, read these files completely:

- `.agents/skills/grpc-expert/SKILL.md`
- `.agents/skills/grpc-protocol-expert/SKILL.md`
- `.agents/skills/json-render/SKILL.md`
- `.agents/skills/ovs-db-analysis/SKILL.md`
- `.agents/skills/kernel-fuse-diagnosis/SKILL.md`
- `.agents/skills/fuse/SKILL.md`
- `.agents/skills/btrfs/SKILL.md`
- `.agents/skills/incus/SKILL.md`
- `.agents/skills/rust-memory-optimization/SKILL.md`
- `.agents/skills/memory-safety-patterns/SKILL.md`
- `.agents/skills/requesting-code-review/SKILL.md`
- `.agents/skills/requesting-code-review/code-reviewer.md`
- `.agents/skills/receiving-code-review/SKILL.md`
- `.agents/skills/quality-auditor/SKILL.md`
- `.agents/skills/quality-auditor/references/verification-gap-protocol.md`
- `.agents/skills/quality-auditor/references/audit-rubric.md`
- `.agents/skills/quality-auditor/references/anti-patterns-guide.md`
- `.agents/skills/verification-before-completion/SKILL.md`
- `.agents/skills/agent-self-evaluation/SKILL.md`
- `.agents/skills/application-security/SKILL.md`
- `.agents/skills/rust/SKILL.md`
- `.agents/skills/rust-patterns/SKILL.md`
- `.agents/skills/rust-testing/SKILL.md`
- `.agents/skills/zerolang/SKILL.md`
- `.agents/skills/svelte/SKILL.md`
- `.agents/skills/svelte-code-writer/SKILL.md`
- `.agents/skills/web-design-guidelines/SKILL.md`
- `.agents/skills/unified-memory/SKILL.md`
- `.agents/skills/using-superpowers/SKILL.md`

Mandatory even when the task does not mention these domains. Every subagent and model handoff must repeat the preload for its own session — a parent's preload does not count for a child. For OP-DBUS PluginSchema, generated plugin services, reflection, and seal/freeze/hot work, `grpc-expert` takes precedence over the generic `grpc-protocol-expert`; use the generic skill for protocol, channel, TLS, streaming, and observability concerns. For a live 3tchedFS mount failure, EIO, hang, or kernel FUSE diagnosis, `kernel-fuse-diagnosis` takes precedence over the generic `fuse` skill; use `fuse` for libfuse userspace API, callbacks, and mount debugging. Use `btrfs` for the designed cache subvolumes, snapshots, and send/receive. For the mount's 256-slot table, byte budget, `Drop` charges, arenas, and Rust allocation, `rust-memory-optimization` takes precedence over the general `memory-safety-patterns` skill; use `memory-safety-patterns` for cross-language ownership, RAII, and resource lifetime.

For Incus instance/profile configuration, disk declarations and managed storage volumes, read `incus` before applying lower-level Btrfs operations. Its Btrfs container filesystem volumes are subvolumes; VM disks use backing files. Distinguish a subvolume containing a partitioned disk image from a subvolume used directly as a filesystem, and distinguish pool-level backing from per-instance storage. Do not assume a native volume declaration implements an external seeded-leaf/GPT layout. The skill is project-local guidance sourced from official Incus documentation; it does not authorize bypassing identity-bound provisioning.

The container is the identity. They are one thing, and it speaks in the first
person. Identity is proven once, at login, and the user is routed to their own
container, which is their identity. The identity is the container. After that
nothing asks it to prove who it is again. The container is a perspective: it
looks out at the world, and everything it needs is inside it, reached through
the FUSE filesystem. 3tchedFS is that local, typed filesystem, projected from
the sealed blobs and live SHM state.

**Naming: the control plane is Malkovich (owner, 2026-12-24).** The container
is the identity, the container is the perspective, and Malkovich is that
vessel: always on, root without execution rights, so it delegates execution.
It does its own I/O as itself through its own mount, so the identity is the
read-write vessel, not a read-only projection. `3tchedDbus` (now only the
checkout path `/srv/git/3tchedDbus`), `3tchedCtlChatbot` and `assistant` are
retired as names for the control plane. `3tchedFS`, `threetched`,
`op-assistant-grpc` and the `assistant.v1` wire package are not those names
and stay.

**Naming: 3tchedFS vs threetched (owner).** `3tchedFS`, with the digit, is
our own code. `threetched`, spelled out, is the code backed by the ZeroClaw
binary. Never mix them. Our filesystem is `3tched-fs`
(Cargo package `_3tched-fs`, plugin `_3tched_fs`, source directory
`crates/_3tched-fs`). The ZeroClaw-derived executable and surface
are `threetched`. Host views are separated: `/run/mounts/3tchedFS` exposes our
OP-DBUS plugins; `/run/mounts/threetched` exposes `threetched`,
`threetched_plugins` and `threetched_skills`. Both views use our FUSE engine and preserve
the same sealed catalog and identity enforcement. Source definitions do not
establish that either mount is currently deployed; verify runtime receipts.
Container runtime layout (owner, 2026-11-22): everything mounted into a
container lives under `/run/mounts`: both FUSE views (`/run/mounts/3tchedFS`,
`/run/mounts/threetched`) and the host bind (`/run/mounts/opdbus`, with
`tunnel/` for the chatbot; `/run/opdbus` links there). `/run`
is the container's own Incus `tmpfs:` disk so systemd does not cover those
binds. No `/opt/run-mounts` for these.

- Use D-Bus first. That is why this is Operation D-Bus. Every action is a
  D-Bus call, made through the identity's mounted 3tchedFS (FUSE) namespace.
- Find methods, arguments, results and errors through that namespace; do not
  invent parallel API clients, endpoints, or schema definitions.
- Keep identity and capability enforcement on every call. Going through the
  filesystem does not remove the permission boundary.
- Confirm completion by the call's receipt and the resulting state, not by a
  local write that succeeded.
- If a surface is missing or denied, diagnose the projection, capability, or
  backing code. Do not route around the identity or around the mount.
- **System and dev calls run as the control-plane chatbot (owner,
  2026-12-06).** Every automated system call (for example the pushed
  system-graph refresh) and every dev/agent call to a sealed method is made
  as **Malkovich**, the configured control-plane chatbot. Resolve the
  service identity from its current committed container binding, not from
  its display name. Never act as the host user or another identity, and
  never mint a credential. Malkovich is
  the control plane: it is always on, and it is root without execution
  rights, so it delegates execution. Temporary exception (owner,
  2026-12-22): Malkovich is in `$EXECUTION-AGENT` while the re-provisioned
  control plane is repaired; making no-execution active again is the last
  step. It is the DevOps, the brain, the
  memory loop, the learner, the delegator and the orchestrator. Every other
  chatbot is a user, and users such as Gnoppix are users, never the control
  plane.
## Agent operating contract

### Scope and execution
- Identify the requested outcome, affected components, and evidence needed
  to show completion before editing.
- Maintain one shared task with clear file ownership when delegating.
  Subagents inherit the same scope and permission limits.
- Complete authorized work autonomously. Do not ask permission for routine
  reads, isolated tests, reversible edits, or implementation choices.
- Follow demonstrated dependencies. Do not expand a repair into unrelated
  refactoring, new infrastructure, or speculative optimization.
- When new evidence expands the scope, state why and update the task.
- **Check before creating (owner, 2026-12-24).** Before adding anything — file,
  unit, component, helper, doc — search for an existing one. Use it if it is right;
  if it is wrong or stale, modify or delete that one rather than adding a parallel.
  Duplicates accumulate invisibly and have done so here; a working duplicate is
  still a defect.

### Memory routing and authority
- Maintain a map of each memory source: its purpose, scope, owner, and
  how to retrieve and update it.
- Retrieve relevant prior decisions before repeating an investigation
  or proposing an architectural change.
- Treat conversations and tool histories as evidence of prior work.
  Verify present code, deployment, permissions, and runtime state at
  their authoritative sources.
- When sources conflict, identify the disagreement, compare dates and
  provenance, and verify the affected claim. Do not silently pick one.
- Write findings back to the appropriate context with source links,
  verification status, and uncertainty. Mark superseded conclusions.
- Store secrets only in the designated secret store, never in general
  conversation memory.
- Environment variables and secrets (owner rule, 2026-11-18): every new
  secret goes in `/etc/op-dbus/secrets/` as one file per secret, and every
  new non-secret setting goes in `/etc/op-dbus/env/` as one file per
  setting. Never put environment variables or secrets in `.bashrc`,
  `.bash_profile`, `.profile`, `.bash_secrets`, or any `.env`/ENV file.

## Host-service policy (runit)

This server runs **Artix Linux with glibc**, not Chimera or a musl-based host.
Build and test the server for `x86_64-unknown-linux-gnu`. An installed musl
cross target or the Codex executable's own musl packaging does not change the
repository's native target. Any separate container portability test must name
its target and must not substitute for the Artix/glibc verification gate.

This host runs **runit** as PID 1. Manage services with `sudo sv <command> <service>` (e.g., `sudo sv restart op-grpc-bridge`). `sv` needs root to read `supervise/ok`.

- `/etc/runit/sv/<service>/run` is the service definition.
- Enabled by a symlink in `/etc/runit/runsvdir/default`.
- Update path: edit the `run` script or install a new binary, then `sudo sv restart <service>`.

Do not edit `/run/runit/service` directly. Do not invoke `runsv`/`runsvdir` by hand. **s6 is legacy**: `service6`, `s6-rc`, `s6-*`, `/run/service` are stale — treat any doc assuming them as historical. Note: `/usr/local/bin/systemctl` on this host is a shim that returns plausible answers — using it masks the deprecation; always use `sv`. Do not use `systemctl` or other foreign service-manager CLIs. Container/app deployment uses D-Bus via `busctl`.

## Network

Read this section. Do not skip it and re-derive the topology. Do not probe
listeners, flows, or namespaces to relearn it. Re-check only the one claim
you are about to change. `docs/src/operations/network.md` is a dated log;
sections in it are superseded. It is not the current map.

Checked 2026-11-27, read-only. The same map is injected for kiroween sessions
from `/srv/git/kiroween/.kiro/steering/network-topology.md`.

- The container is the identity is the WireGuard key. There is no mux. A mux
  exists only to find the container, and the connection was already handed the
  identity. Do not select by listener port, peer IP, or request bytes. The
  browser is never authenticated again.
- First step: the identifier already in the identity sled, then OpenFlow to
  that container. No route, or an inactive, unanchored, or expired identity:
  nowhere. No NORMAL fallback.
- The browser UI is the container's own `https://127.0.0.1:8443/` (HTTP 200
  `text/html` on 2026-11-27 in both kiroween, lxc, asset `start.B3vC46NB.js`,
  and Jeremy, incus, asset `start.Bz_1mM2m`). `:8080` is not this UI. Do not
  change ports.
- Not the UI: host `op-grpc-bridge` on `10.0.0.2:20000` and `:20001`; host
  `op-web-server` on `10.0.0.2:8080`; socat `100.96.0.5:8080` → `10.0.0.2:20000`;
  socat `100.96.0.5:8090` → `10.0.0.2:8090`; incusd on `100.96.0.5:8443`.
  `10.0.0.2:8090` inside a container is the identity door.
- **The tunnel mux is deprecated (2026-12-24).** `10.0.0.2:8090` on the host is
  `op-tunnel-mux`, which refuses every connect unless a container holds its
  `Accept`. The local plain-HTTP entry bypasses it: it reaches the door on
  `127.0.0.1:8090` and verifies/dials SNI `10.0.0.2`, which is the certificate
  name. Nothing else should target `10.0.0.2:8090` until the mux is rebuilt.
- **The plain-HTTP `:8080` entry is deprecated but still the only
  browser-reachable surface (JEV 2026-12-24, 0.94; `enabled-services:13` marks
  `op-web` deprecated as a backend, and `activate.sh:489-492` stopped installing
  it on 2026-12-01).** `https://127.0.0.1:8443/` is the intended app but has no
  host listener, and the door serves only `/compliance*` on `/`. The entry stays
  linked and running until the door serves the staged UI and the browser can
  dial TLS itself.
- Running, not the design: `op-tunnel-door` splices to `127.0.0.1:8443` in
  kiroween and Jeremy. `3tchedChatbot` splices to `10.0.0.2:8090`. The splice
  delivers bytes. It does not find the container.
- Target, not built: OpenFlow on `ovsbr0` into the container netns. No container
  NIC. Door stays `127.0.0.1:8443`. Linux drops `127.0.0.0/8` arriving on a
  non-`lo` interface unless `route_localnet` is set there (`all=1`, `ovsbr0=0`).
- OpenFlow is not carrying this. `ovsbr0` ports are `eth0` and the internal
  port. One flow: cookie `0`, priority `0`, action `NORMAL`.
- **Containers deliberately have no NIC (owner, 2026-12-24).** The only way in is
  the identity carrier (Perspective TLS → `tls.login` → the `browser_carrier`
  duplex) and the mount; nothing dials a container, so do not add a `nic` device
  or a TCP hop into one to "fix" reachability. The guest's `127.0.0.1:8443` is
  loopback *inside* it and is reached through the carrier, not by address.
- Do not put `CloudflareWARP` on `ovsbr0`. Layer-3 tun, not a bridge port. Host
  egress uses the WARP table (`not from all fwmark 0x100cf lookup 65743`).
  Bridging it cuts every outbound path.
- Flow writes only through sealed plugins (`openflow`, `ovsdb_bridge`,
  `rovs_commands`, `rtnetlink`) via zcall. Never `ovs-*` writes.


**Owner clarification (2026-09-13): there is no deployment script. Deployment
is btrfs send/receive of the prepared filesystem snapshot.** The release
boundary is the snapshot's contents and the send/receive transfer. Existing
`deploy/` scripts are source/history or preparation tooling; neither
`build-golden.sh` nor `btrfs-layout.sh` defines the current deployment mechanism.
Never hand-copy binaries onto a running host as a deploy step.

**Owner decision (2026-10-14): `./activate-golden.sh` at the repo root is the one
command for deploying a new version.** It runs the internal
`deploy/lib/golden/build-golden.sh` helper, then `op-release-launch release`:
btrfs send/receive of a golden snapshot into the inactive of two slots, then a
live read-only overlay swap at `/opt/op-dbus/current` (active + previous only;
`op-release-launch rollback` undoes it). The 2026-09-13 "no deployment script"
rule above is superseded for this entry point; the transport is still send/receive.

**Owner decision (2026-12-18): dev and golden are separate scripts.** Everyday
development on antix1 uses only `./dev-release.sh` at the repo root:
`./dev-release.sh` prints the plan, `./dev-release.sh --apply` releases. It
diffs the tree against the live dev build's source commit (from the build-OS
execution receipt), follows reverse dependencies to every binary package that
links a changed crate, builds only those packages in the warm build target
(every other binary stays from the last build), seals (seconds when the catalog
is unchanged), then takes a readonly snapshot and swaps the overlay at
`/opt/op-dbus/current` with live/rollback kept. `--since COMMIT` widens the
diff. `./activate-golden.sh` is client delivery only: the full workspace build
(`deploy --with-build`) and btrfs send/receive. Do not use it, or its
`dev-release` verb, for development; the name keeps dev from drifting into
golden. This supersedes the 2026-12-17 `activate-golden.sh dev-release` entry.

`deploy/lib/golden/build-golden.sh` only populates and validates
`/opt/op-dbus/golden` from already built artifacts and an already sealed,
persisted catalog. Set `OP_PERSISTED_CATALOG_SOURCE` to use an isolated release
catalog; the script validates and copies it but never reseals it. It does not
create the read-only release snapshot, send
or receive it, activate a received filesystem, install files into the running
host, or restart services. `--golden-only` remains a compatibility alias for
its default behavior; the former `--live-only` and `--no-restart` modes are
retired. Snapshot creation, `btrfs send/receive`, target activation, and any
deliberate target service action are separate operator steps.

```sh
CXXFLAGS="-include cstdint" cargo build --workspace --release
sudo target/release/opblob seal-shm            # explicitly reseal after the build
sudo target/release/opblob persist             # retain the catalog across reboot
```

After builds, explicitly run the freshly built `opblob` to seal the release catalog; bridge startup only consumes sealed blobs and never reseals. For isolated release preparation, use `seal-plugins <new-catalog-dir>` and pass that catalog as `OP_PERSISTED_CATALOG_SOURCE`; publishing live SHM remains part of activation. Match the service's schema-shaping environment. The renamed cognitive code reads `COGNITIVE_*`: `COGNITIVE_QDRANT_URL` defaults to `http://127.0.0.1:6334`, matching the current `deploy/runit/op-grpc-bridge/run`; the historical `COGNITIVE_MCP_QDRANT_URL=http://10.200.0.2:6334` instruction is obsolete. After an explicit GNU-target build, use `target/x86_64-unknown-linux-gnu/release/opblob`, not an older default-target artifact. Verify the live and persisted catalogs match after activation. Review catalog removals and keep a recoverable copy before a full reseal, which sweeps plugin IDs absent from the build.

The commands above describe build/catalog preparation, not deployment. Do not
infer a live install or restart from a successful build or snapshot preparation.

**Clean-baseline activation (2026-09-22):** local releases are received under
`/opt/op-dbus/releases/<release-id>` and selected by the atomic
`/opt/op-dbus/current` symlink. The operator procedure and rollback contract
are in `docs/src/getting-started/local-release-activation.md`. Executable and
selected configuration paths link into the received read-only tree; writable
service supervision, credentials and runtime data stay outside it. The
`threetched` runit service owns the pinned threetched executable on loopback
8084; the duplicate `zeroclaw` service name is retired. This defines the
previously missing activation contract, not a new deployment script.

## Workspace shape and build

The workspace has **37 member crates under `crates/`, plus the root `op-dbus`
package** (38 workspace packages total). The root package has no application
binary. Binary targets live in members: for example `op-grpc-bridge` and
`op-grants-materializer` in `op-grpc-bridge`, `op-web-server` in
`op-web`, `opblob` in `op-plugins`, `3tched-fs` (our 3tchedFS schema filesystem,
package `_3tched-fs`, Rust 2024 edition) in the retained `crates/_3tched-fs` directory, and `op-runit-systemctl`/`svd` in
`op-runit-systemctl`. A binary target or runit directory is source inventory,
not proof that it is deployed; reconcile it with `enabled-services` and
`retired-services`. There is no `op-projection` crate. `[patch.crates-io]`
patches only `rovs-openflow` (vendored fork for OF1.5 `packet_type` match at
`vendor/rovs-openflow`). `op-ml`, `op-gallery-gen`, and `op-uds-relay` have manifests under `crates/`
but are outside workspace membership; `op-ml` remains disabled for the ort API breakage (`#ml-fixme`).

**Rust-first: no new Python.** New automation, probes, and helpers go in Rust (`cargo run --bin <name> -p <crate> -- <args>`, a small binary in the relevant crate, or a `cargo-script`-style one-shot) or in shell + POSIX tools (`jq`, `curl`, `busctl`, `sv`). Do not add new `.py` files to the repo. Pre-existing scripts under `scripts/` (`export-llm-sessions-to-notebooklm-sources.py`, `or-fusion-archive.py`, `notebook-sources-cleanup.py`, etc.) are grandfathered — maintain them in place, don't propagate the pattern.

**Skill runtime tools may be run directly (owner, 2026-10-14).** The tools that back the skills installed by `install_3tched_skills.sh` — `zero`, `bd`/`bv` (beads), `trestle` (Compliance Trestle), and the Hugging Face stack (`hf`, `trl`, `trackio`, `transformers`, `sentence-transformers`, `datasets`) — are installed in the user environment (`~/.local/bin`, uv tools) and agents may invoke them directly, without delegation and despite being Python or third-party tools. This exception covers running those tools; it does not allow adding new `.py` files to the repo or wiring them into op-dbus services.

All cargo commands run from repo root:

**Owner decision (2026-10-17): JEV owns Cargo model selection and worker
routing.** Do not assign a Cargo-specific model, map caller families to models,
or wrap Cargo in another LLM dispatcher. Use JEV's existing routing without
model overrides. The primary agent stays available for source review,
decisions and user communication; execution workers run the assigned command
without recursively delegating it.

One Cargo process at a time: if Cargo, rustc or Clippy is running, do not start
another. Workspace-wide builds, checks or tests require an explicit workspace
request. The native target remains `x86_64-unknown-linux-gnu`; do not install
binaries or restart services as part of a Cargo run.

**Coordinated builds (owner, 2026-12-27).** On antix1 all agents share one build
line, kept by the local agent relay (`crates/op-agent-relay`, its own Cargo
workspace so that no release ships it). Run Cargo as
`op-agent-relay build --from <agent id> -- <command>`; `./dev-release.sh --apply`
joins the line by itself. A release is refused while its tree lacks commits on
`origin/dev`. Lint work never delays a build: run it as
`op-agent-relay build --lint …`, which waits for ten idle minutes and stops with
exit 75 when a build arrives. The `tester` agent (owner, 2026-12-28) does this by
itself: in idle time it runs fmt, Clippy and tests for each crate changed on `dev`,
and messages the others when something got worse. `op-agent-relay who` lists agents and the line.

```bash
cargo build --workspace
cargo check -p <crate>
cargo test --workspace --all-targets --all-features
cargo test -p <crate> <test_name>
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

**Build gotchas**:
- **Release builds need `CXXFLAGS="-include cstdint"`** — vendored RocksDB in `cozorocks` fails on modern GCC without it.

**Frontend — single Vite app (Kiroween hackathon primary)**:

On `hackathon/kiroween`, Golden's **default** GUI is the vendored pop-art chat
canvas at `vendor/kiroween-ui/` (BIG WAVE palette; pin
`vendor/kiroween-ui/golden.pin.json`). Set `GOLDEN_UI_SOURCE=3tched.com` for the
former external checkout at `/srv/git/3tched.com`
(github.com/repr0bated/3tched.com). Both are SvelteKit + Vite + `@json-render/svelte`
and talk only to the `:8090` door (one generic `PluginService/CallMethod` over
gRPC-Web, exactly one OIA1 or SID1 credential). op-web serves the staged SPA
from `/usr/local/share/op-dbus/dashboard/` — the dashboard root,
`http://<host>:8080/`. See `deploy/lib/golden/PRODUCTION-UI.md`.

**Owner UI stack rule (2026-10-11):** implement application interfaces only
with Svelte/SvelteKit, Vite and json-render's Svelte renderer. This applies to
every user and chat mode, including generated interfaces. Every visible UI
element must be declared in the active catalog and implemented in its registry.
Installed skills for other frameworks are reference material only; they do
not authorize React/JSX/Next.js components,
another renderer, or framework dependencies in this application. Apply their
framework-independent guidance only where it fits this stack. The shared
UI-authoring preflight applies across modes; each caller keeps its existing
grants. Documentation availability never grants file or operation access.

```bash
# Build and deploy at op-web's root (from the UI repo)
cd /srv/git/3tched.com && LANDING=prod VITE_OPDBUS_DOOR=https://10.0.0.2:8090 npm run publish:op-web
cd /srv/git/3tched.com && URL_PREFIX=/ VITE_OPDBUS_DOOR=https://10.0.0.2:8090 npm run publish:op-web

# Dev server
cd /srv/git/3tched.com && npm run dev
```

`LANDING` is the mount name under the static root (`live`, `prod`, `3tched`). `URL_PREFIX=/` is the dashboard root, and there the script replaces only `assets/` and `index.html`. A named mount is a separate directory under that root. op-web does **not** embed the UI via RustEmbed — it serves the deployed static files. There is no pairing. The current op-web identity endpoint refuses to infer a browser identity from a TCP source address; remote pickup uses the decoy issuer or an authenticated injecting host page.

On the configured HTTP pages at `10.0.0.2:8080` and `10.0.0.4:8080`, the UI uses op-web's existing same-origin Axum gRPC-Web connector, which forwards the unchanged identity metadata to the TLS door at `10.0.0.2:8090`. Other origins keep the direct HTTPS door. The generic `PluginService/CallMethod`, sealed capabilities, and interceptor identity checks remain the admission path; the connector does not mint or select an identity.

**Owner decision (2026-11-29, Kiroween): vendored pop-art is Golden primary.**
Default `GOLDEN_UI_SOURCE=kiroween` builds `vendor/kiroween-ui/` from its
lockfile pin into host dashboard / guest `op-browser-ui`, preserving
`dashboard/compliance`. The 2026-10-29 “no vendored UI / build 3tched.com HEAD”
rule remains the **fallback** path (`GOLDEN_UI_SOURCE=3tched.com` → pin
`vendor/3tched-ui/source.pin.json`, manifest `3tched-ui.json`). The former
pinned archive at `vendor/3tched-json-render-ui` stays retired.

**Deprecated** (do not use for new work):
- `crates/op-web/ui/` and `crates/zeroclaw-gui/` — deleted 2026-09-18 together with the device-pairing path they existed to call (`/pair`, `/admin/paircode/new`, removed 2026-09-04). Do not resurrect either.
- `/srv/git/operation-dashboard-ui-07` — old operator console, superseded by `/srv/git/3tched.com`.
- `crates/` dev dashboard (`crates/src/`) — legacy dev tooling.

**CI does NOT gate `cargo test` or `cargo clippy`** — never assume "CI green" means tests pass. The only CI code review is the Codex full-repo-review action (best-effort LLM pass, not a deterministic check).

## Conventional commits

Commit each completed task separately on the permitted branch. Include only that task’s changes. Push the permitted branch to origin after every completed task.

No stubs or placeholders are allowed anywhere: no stub pages, empty or link-only docs, TODO/placeholder text, `todo!()`/`unimplemented!()` or mock code standing in for real behaviour. Finish the real thing or leave it out.

`feat` / `fix` / `docs` / etc. with scoped `(<crate>)` and `!` for breaking changes (e.g., `feat(op-plugins)!:`, `fix(mcp):`). Convention only — no enforced hook.

## Verification and testing — manual/on-request

**Owner correction, 2026-10-18:** implement → build → deploy. Tests, Clippy,
formatting checks and `/verify` run only when the owner explicitly requests
them; do not start them automatically before or after deployment. The owner
may assign those checks to a downtime agent. This supersedes the earlier
automatic/deferred verification workflow.

This includes disposable-VM tests and custom smoke fixtures. Do not make their
execution or repair a pre-installation/deployment gate. Further testing waits
until after deployment and an explicit owner request.

Perform the build required for the change and deploy only within the authorized
scope. Keep bounded operation receipts, safety checks and readiness evidence
separate from a test-suite pass; report built, installed, deployed and tested
status accurately. Do not repeat unchanged successful checks or turn a missing
test run into a pass.

When explicitly requested, `/verify` remains `cargo fmt --all -- --check` +
`cargo clippy --workspace --all-targets --all-features -- -D warnings` +
`cargo test --workspace --all-targets --all-features`. Workspace commands still
require an explicit workspace request. CI does not establish these results.

## Architecture — the load-bearing invariants (read these before touching plugins, state, or identity)

- **Identity storage lifecycle (owner correction 2026-10-05).** Cozo owns identity-to-leaf/loop assignment and isolation. One immutable physical seed is shared through read-only views; each identity keeps its own writable leaf and the existing seven subvolumes. Only the external host provisioner may add a new blank leaf once, during explicit creation. Login, start, stop, logout, restart, bridge recovery and failed-start cleanup must NEVER add/remove Btrfs members. Start verifies/remounts the existing pair through the host mount owner; stop leaves membership and data intact. The bridge only verifies externally mounted storage and records logical attachment. Do not interpret `attached=false` as device removal. No root copies, snapshots, new subvolumes or OverlayFS fallback during identity provisioning. Never modify a seed while retained leaves depend on it. Older add-on-start/remove-on-stop guidance in source, handoffs and signals is superseded; do not restore it. Host release snapshot/send/receive below is a separate deployment mechanism.
- **D-Bus is the only control plane.** Every plugin is a D-Bus object at `/org/opdbus/v1/plugins/<name>` under `org.opdbus.v1`. No `Command::new(...)` subprocesses, no direct file reads for live state, no polling loops in plugin/service code. New backend capabilities register as plugins in `crates/op-plugins/src/default_registry.rs` — never as new gRPC proto service packages.
- **The plugin IS the schema — one source of truth, nonnegotiable.** That single schema is sealed into the blob, which IS the plugin. D-Bus method signatures, 3tchedFS operation files, gRPC shapes, and UI field renderers derive from it. Validate inputs against it. Each plugin defines its schema under `crates/op-plugins/src/state_plugins/`, using `plugin_scaffold_helpers.rs`. **There must be no parallel plugin schema source in a repository-level or plugin `schemas/` directory.** The former plugin capture directories, separate section files, and JSON-file loader have been removed. `crates/op-grpc-bridge/src/schema_loader.rs` still exists by name, but it reads only a manifest-pinned `PluginSchema` from the sealed blob catalog; it is not a file-schema fallback. **Owner correction (2026-10-18): capture threetched's full `config schema` from the verified binary on every seal.** The shared capture fixes the runtime config directory, checks the binary and manifest, and supplies native_config, MCP, model_routes, plugins and skill_bundles. `threetched_contract.rs` contains only access/section helpers; the embedded UPSTREAM IMPORT is retired. Build-time generated bridge contracts explicitly prepare the same capture; runtime consumes the sealed catalog and never starts capture as a fallback. Do not restore an embedded schema or add independent captures using the sealer's ambient environment. The per-section generator and generated surface were retired on 2026-10-04. Older docs claiming a single `plugin_schema_defs.rs` are also stale — that file does not exist.
- **The sealed blob IS the plugin.** Present state lives in the sealed blob catalog at `/dev/shm/opdbus/plugin-blobs/<plugin_id>.<schema_hash16>.blob`. A plugin exists ⟺ its blob is in the catalog. The sole writer is the blob sealer in `op-blob`. Consumers read SHM directly (zero-copy) — they never re-hash and never consult the Rust registry for existence. The old `/dev/shm/opdbus/schemas` folder and `live-schema.json` are gone.
- **MutationEngine owns state; streaming comes from SHM (owner reaffirmed 2026-09-13).** MutationEngine folds authoritative backend results into the complete state tree, including child objects, and commits that state to canonical SHM before change notifications. Child updates/deletions must preserve unrelated children and parent fields. Existing subscriptions derive their values from committed SHM; an in-memory event payload, method argument, or generator buffer is not a second state authority. Preserve verified principal/session scope for private state. Do not add a separate per-method streaming control plane or claim a buffered unary response provides state streaming.
- **MCP retired — initial setup error (owner correction 2026-10-28).** There is no MCP interface. MCP was part of the initial setup in error and has been replaced by 3tchedFS: an identity reads and calls sealed methods only through its own mounted namespace (`operations/<plugin>/<method>/call`), admitted and receipted by the bridge. Do not build on, document as current, or re-enable the bridge's `/mcp` endpoint, the leftover `3tched-fs mcp` subcommand, router MCP bundles, or in-process cognitive/compact MCP. The former text ("MCP gateway (settled): one public MCP door on `:8090`…, compact mode 4 meta-tools in op-web…") is superseded. Never create new shims or point external clients at `op-assistant-grpc`.
  - **One exception (owner, 2026-12-06): a per-identity MCP endpoint for ZeroClaw's chat agents.** Chat reaches providers through the `threetched` gateway (ZeroClaw, unpatched) as an ordinary `/ws/chat` client, and ZeroClaw is the MCP client for tool calling (owner chose ZeroClaw MCP over the AI SDK MCP client). The bridge may serve one MCP endpoint per identity agent, listed only in that agent's `mcp_bundles`. Its tools are generated from that identity's sealed 3tchedFS namespace; every `tools/call` enters `Runtime::call` as that identity, passes the tracker and JEV (appropriate, authorized, safe), executes in the identity's own container, and completes only on the bridge receipt. A call is accepted only while the tracker holds an admitted `Running` chat turn for that identity. This does not re-enable the bridge's public `/mcp`, the `3tched-fs mcp` subcommand, router MCP bundles, cognitive/compact MCP, or any MCP door for external clients. Research: `reports/ZeroClaw gateway vs MCP tool calling.md`.
- **`threetched` is retired (owner decision, 2026-11-08).** The name is not a plugin, service, method, schema, route or module. Its former routing and config role belongs to the autonomous `threetched` executable (ZeroClaw-derived, `/usr/bin/threetched`), which is binary-backed; 3tched is our code. Our code reaches that functionality only through the sealed `threetched` plugin and its discovered methods. The `threetched` runit service, the `/var/lib/threetched` config directory, the `threetched.json` manifest names, the `/api/threetched/*` HTTP paths and the `cap.software.threetched.*` capability strings are retained runtime and grant identifiers, not plugin names; changing any of them is a separate live change.
- **External binaries back plugins; the plugin remains the single schema source.** 3tched / threetched (`threetched` in code, now retired) is the framework/schema/plugin integration backed by the autonomous `/usr/bin/threetched` executable. The reproducible threetched input is pinned in `vendor/threetched/source.pin`; `vendor/threetched/build-threetched.sh` applies the checked-in patches and emits `target/threetched-artifacts/threetched/{threetched,manifest.json}` without installing it. `build-golden.sh` validates the pin, patch and binary provenance, then stages the binary, `/usr/share/op-dbus/threetched-manifests/threetched.json`, `/etc/op-dbus/threetched-runtime.toml`, and the tracked default skill bundle into the golden filesystem. The `threetched` runit service verifies that manifest, exact commit, binary digest, and version before exec, then seeds its private runtime config and skills from those staged bootstrap files. A fresh checkout includes the digest-pinned upstream source archive, patches and build recipe; the helper verifies and uses that archive by default. Cargo registry dependencies and system build tools still need provisioning. Owner correction (2026-10-11): the executable and runtime-facing branding are lowercase `threetched`; the FUSE discovery source is `threetched-surface.rs`. Preserve upstream repository URLs, licenses and historical provenance. The former instruction to keep the executable named zeroclaw is superseded. The plugin contract is `threetched_contract.rs` (the former `threetched_contract.rs` is retired), and source attribution may identify `zeroclaw config schema`.
- **Owner-confirmed lifecycle and model roles (2026-09-13, reaffirmed 2026-09-14).** Waypipe is retired: its crate directory, Cargo membership, binary target and protocol are absent; `retired-binaries`/`retired-services` prevent stale build or service artifacts from entering golden. Do not restore it in source exports or release inputs. Malkovich is the control-plane chatbot, not an `assistant` container. The historical Gemma routing role is model agnostic; the `op-gemma` crate is retired (2026-09-19: directory, Cargo membership and binary removed, listed in `retired-binaries`) — the `gemma_brain` plugin remains and its role does not constrain the model/provider. Cargo membership and legacy names do not establish active deployments.
- **Factory role correction (2026-09-14).** The former Factory account/platform plugin is retired from the registry and dispatch. The intended access is CLI/SSH; routing belongs to the `threetched` executable (`threetched` is retired, 2026-11-08), and Factory billing requires an actual native binding. Provider names or relabelled direct upstream routes do not prove that binding. A future Missions integration needs its own verified native contract; do not restore the retired REST platform methods from historical fixtures or docs.
- **Standalone vendor adapters are retired (2026-09-14).** The `op-grpc-adapters` crate directory and its `op.adapters.v1` protocol are absent after Netmaker retirement. Its duplicate mail/MQ services bypassed canonical plugin admission. Do not restore this crate or its old Netmaker clients. The existing bridge `operation.mail.v1` service and retained EMQX plugin are separate surfaces; their presence does not prove every mail or MQTT method is implemented.
- **Identity minting and metadata (owner reaffirmed 2026-09-13).** The identity subsystem owns minting the identity and its SealedId/SID1 credential blob. This is distinct from an OPBLOB01 plugin blob and does not belong in the plugin catalog. Clients forward the authored credential through the transport's identity metadata; they do not mint or reconstruct it from genesis/trace/key headers. Verify minting, persistence, injection and receiver validation as separate links. Current source assigns session/SID1 creation to MutationEngine with the op-identity format; the existence of an HTTP/MCP helper does not prove every gRPC client injects SID1.
- **Identity injection (owner decision 2026-09-25).** The decoy mints the sealed identity blob; the 8090 interceptor anchors the session and writes the identity metadata (`anchor_verified_human_session` and `insert_identity_metadata` in `crates/op-grpc-bridge/src/interceptor.rs`). The oracle (OIA1) is the decoy's signed peer proof; the human credential (SID1) is the session identity for that key. The bridge's own client and MutationEngine are the wrong place for session or identity injection. Source and live state did not match this on 2026-09-25: the interceptor still mints genesis server-side when no session exists (`mint_and_store_genesis` in `anchor_verified_human_session`), and the decoy issuer mints only OIA1. Transport paths (decoy, WARP, door addresses) are in `docs/src/operations/network.md`.
- **Btrfs storage and transport (owner correction 2026-09-23).** Deployment remains the prepared snapshot transferred by `btrfs send/receive`. The earlier global five-subvolume limit and instruction to replace Snowball/cache subvolumes with ordinary directories are withdrawn. Preserve the original `operation-dbus-proto` cache/NUMA/timing architecture: Btrfs cache category subvolumes; authoritative timing plus vector/state subvolumes. See the original repo `branding/product-baseline.md` §12 and `crates/op-snowball/{DESIGN,REQUIREMENTS}.md` (R5). Retention is configurable per storage owner, not a global five-subvolume cap. Parent snapshots do not include nested subvolume contents: snapshot and transport every required member explicitly. Never flatten existing subvolumes or delete historical data to satisfy the withdrawn limit. Preserve security, writer-locking, identity and error-handling fixes while correcting storage regressions. Snowball snapshot sets are superseded by the 2026-11-02 ledger correction below.
- **Snowball is a session ledger (owner, 2026-11-02).** A snowball appends the session ledger. It does not take snapshots and it does not roll back through a snapshot set. Vectorization runs once at the end of the session. A release filesystem transferred by btrfs send/receive is a separate deployment mechanism. The snowball plugin's snapshot surface (`create_snapshot`, `list_snapshots`, `get_snapshot`, `rollback`, `set_retention`, and the snapshot-era `get_current_state`, `get_stats`, `get_projector_stats`), its `SnowballMethods` adapter, the legacy EventChain snapshot RPCs and `op-chain-vectors snapshot` were retired on 2026-12-14 (owner: "there's no snapshots of the ledger"). Do not reintroduce them.
- **No SQLite — use CozoDB.** CozoDB (`op-cozo-store`) is the embedded database for this project. Do not add new `rusqlite` or other SQLite use. `op-cache/src/btrfs_cache.rs` already uses a Cozo index; current `workstack_cache.rs`, `workflow_cache.rs`, `workflow_tracker.rs`, and `pattern_tracker.rs` still use `rusqlite` and remain migration debt rather than an approved pattern.
- **RAG pipeline and Voyage-4 models.** Live source file indexing goes through `code_index` (mode='source') into Qdrant collections: `repos_lsp_*_voyage_4_large` and `repos_lsp_*_voyage_4_lite`. Voyage-4 models are interchangeable across their dimension (1024 for all variants); `_large` and `_lite` refer to model size/quality tier, not embedding space. All collections share a single fused retrieval space and can be queried together. Legacy `repos_lsp_*_voyage_code_4` collections and `repomix_rag` collection are retired — do not use them. The standalone `notebooklm-mcp` service is retired; the plugin-owned `notebooklm` contract and bridge provider remain. Owner reaffirmed NotebookLM conversation/tool-history sync on 2026-10-05; use its declared methods through identity-bound 3tchedFS. Do not confuse this corpus sync with the Voyage source-indexing pipeline.

## Handoff between agents

HANDOFF.md is retired and no longer in the repo. Do not create, read or update a HANDOFF file. Agents' final reports go on the Snowball ledger as signed entries, shown on the seals UI surface. If you have a question, look at the ledger.

Seal through the `snowball` plugin as Malkovich, using the configured control-plane identity (`snowball.seal` grant). Each seal is one MutationEngine call, so it lands on the ledger like every other call: hash-chained, edge-chained and bound to the caller's identity. Pick one `run_id` per agent run (ASCII letters, digits, `-_.:`, up to 128 bytes) and use it for every entry of that run.

- **Your handoff, live, as you work:** post it at each step and before stopping at a usage limit, so the owner sees it stream and a fresh session can resume:
  `deploy/scripts/3tchedfs-invoke.sh livelog post '{"run_id":"…","agent":"…","task":"…","status":"working|blocked|waiting|done","line":"what just happened","steps":[{"state":"done","text":"…: what came of it"},{"state":"working","text":"…"},{"state":"todo","text":"…"}],"blockers":"…","needs_owner":"…","next":"…","commits":["<sha>"]}' --confirm-side-effects`
  Use the run's `run_id`. `steps` (up to 64), `blockers`, `needs_owner`, `next` and `commits` are optional. The Live log view on the chatbot canvas streams it with every ledger entry and host procfs readings (Live, Handoffs and Ledger tabs).
- **Each tool call** (bash, edits, searches; 3tched plugin calls are already on the ledger by themselves):
  `deploy/scripts/3tchedfs-invoke.sh snowball seal_tool_call '{"run_id":"…","agent":"…","tool":"…","input":"…","outcome":"…","ok":true}' --confirm-side-effects`
- **The final report**, once, at the end of the run:
  `deploy/scripts/3tchedfs-invoke.sh snowball seal_report '{"run_id":"…","agent":"…","task":"…","status":"done|blocked|partial","summary":"…","commits":["<sha>"],"next":"…"}' --confirm-side-effects`
- Text fields are capped at 16 KiB, names at 512 bytes, commits at 64. Never put a secret, SID1 or the sled genesis in any field.
- **Read** with `deploy/scripts/3tchedfs-invoke.sh snowball list_seals '{"limit":50}'` (optional `run_id`), or on the Seals view of the chatbot canvas. Each run shows its report with its tool calls under it.
- **Comments** are not authoritative. `deploy/scripts/3tchedfs-invoke.sh snowball comment_seal '{"event_hash":"…","text":"…"}' --confirm-side-effects` links a note (up to 4 KiB) to one sealed entry by its event hash. Comments live in their own Cozo store, not on the ledger; they are unsigned and never change the sealed record. The ledger entry is the record; a comment is commentary on it. Do not cite a comment as evidence.
- **Signatures:** once an identity has its perspective key (`deploy/provisioning/README.md`, Perspective key), the host bridge signs each of its seals with it, and `list_seals` shows each entry as verified, unsigned or invalid. A caller with no WireGuard identity of its own (a host session, an outside agent) is signed with Malkovich's perspective key on its behalf and shows as `control_plane`, with the caller it was signed for; the entry's `agent` still names who made it. Seals made before the key was installed stay unsigned.

## Owner rules carried from the retired HANDOFF

- Work from `/srv/git/3tchedDbus` on antix1, on `dev`. Always use the local repo, not GitHub.
- **The container is the identity.** Find containers by reading the identity sled, not from Incus device config. A mount is not how you pick who is calling.
- **For Gnoppix work, act as Gnoppix.** Never call as jeremy through the host mount session `fb86888e…` ("you are impersonating me").
- **Never print** SID1 (`/agent/user/sealed_id`) or the sled `genesis`, not even part of it.
- **No caches of sealed state.** SHM is the one source of truth.
- **threetched (zeroclaw) is never modified.**
- **Dev releases use `./dev-release.sh`** (`--apply` to release), built and released without asking. `./activate-golden.sh` is client delivery only.
- **No checks or verification before deployment**: "if we run into a problem, we'll run the checks." Exception: "if something's very complicated... then we'll do the checks."
- On antix1 push with `git -c 'credential.helper=!gh auth git-credential' push origin dev`. Never bypass the gitleaks pre-push hook.
- When something is wrong, fix it in place; don't build a new thing beside it.
- Results only: "just tell me the result of whatever you did". No step-by-step narration.

## Signals and task board

- **Append observations to `SIGNALS.md`** rather than letting them evaporate in chat. Three signal types: `💡 SUGGESTION` · `⚠️ CONCERN` · `👁️ OBSERVATION`. Each row: date · model · signal · optional `→ OD-##` link. Models leave status `open`. Promote anything actionable to `WISHLIST.md` as an `OD-##` and link it back.
- **`WISHLIST.md` is the canonical task board** — do not create new TODO docs. Priority buckets: Critical/Urgent → Current → Next → Future → When I Have Staff. Dispatch syntax: "dispatch <ID> to <agent>" spawns an agent with the task context and updates status here.
- **Read recent `SIGNALS.md` rows before non-trivial work** in the area they touch — the file records load-bearing gotchas (stale vendored deps, live/deployed drift, the live-vs-intent identity topology) that source alone will not surface.

## Stale documentation

- **README.md is stale**: crate count (31) is wrong, `cd lovable` is a deleted directory, `sudo service6` references are retired. Prefer AGENTS.md and source over README claims.
- Many older deploy scripts and HANDOFF docs still reference s6 — treat them as archival; runit/`sv` is current.
- Anything mentioning `/dev/shm/plugin_schema.dat`, `live-schema.json`, or `/dev/shm/opdbus/schemas` is describing a retired design.
- Anything mentioning `OIB1`, `oib1:`, `blob_ref`, `SessionIdentityBlob`, or `x-opdbus-identity-blob-bin` is pre-2026-09-01 and stale; the session-identity envelope is now `SID1` / `SealedId`.
- Anything referencing `crates/op-web/ui/`, `zeroclaw-gui`, pairing codes, or `operation-dashboard-ui-07` — the production UI is `/srv/git/3tched.com` (github.com/repr0bated/3tched.com), deployed from that repo through `scripts/publish-op-web.sh`. `LANDING` selects the mount name; `URL_PREFIX=/` selects the dashboard root.
- Older deployment-script and backup/restore hierarchy descriptions are not current deployment authority. Deployment is btrfs send/receive of the prepared snapshot — see architecture invariants above.

## Subagent and model selection

Cargo execution follows JEV routing above; the guidance below does not allocate
Cargo models.

**Owner preference (2026-09-13, model names withdrawn 2026-09-24,
reaffirmed 2026-09-30): assess task
difficulty and required reasoning before delegation, and use the cheapest
available model that can complete it at the same quality.** A lower price must
not thin the answer, skip evidence, or weaken a judgment. If the cheaper model
would lose accuracy, completeness, or care, use the more capable model. Pick
from the models the session can actually launch. Do not inherit an expensive
parent model by default, and do not pin a product or model id in this file.
Use a low-cost model for lookups, inventory extraction, documentation
assembly and routine non-Cargo checks when that model can match the
quality of a more capable one. Choose low effort for mechanical work and
medium effort for bounded reasoning. Escalate when the task's quality needs
it or a cheaper attempt falls short, and briefly state why.

Keep the primary agent available for user communication and coordination.
Delegate longer execution and research jobs, use nonblocking progress checks,
and avoid long blocking tool calls on the primary. User messages steer active
work; answer them promptly while delegated work continues. Small immediate
edits and decisions can remain with the primary when delegation would add
overhead.

**Owner requirement (2026-10-20), general across tasks:** long-running execution
must survive interruption or exit of the chat. Use an execution subagent or
background worker, with the actual host command detached from the chat/tool
process group, closed stdin, persistent logs and a durable completion receipt.
A background subagent alone does not establish process survival. Keep this chat
available; after reconnecting, reconcile the existing process and receipt rather
than rerunning creation or mutations. Preserve JEV Cargo routing, single-Cargo
exclusion and authorization boundaries; detachment grants no additional access.

For non-Cargo delegation, choose the appropriate agent role:

- `Explore` (fast read-only) for locating code, grepping symbols, answering "where is X."
- `Plan` for architecture and design before writing code.
- `general-purpose` only when the task needs multi-step reasoning or execution that Explore or Plan cannot cover.
- Use a more capable model for complex cross-crate reasoning, security review, or ambiguous architectural decisions, and for any standard edit, build fix, or test whose quality would drop on the low-cost agent.
- Do not spawn a subagent for a single-file edit or a direct grep you can do yourself.

## Cursor Cloud specific instructions

- Provision from the repository root with `sh scripts/claude-cloud-setup.sh`. It installs the verified-workspace packages and Rust 1.97.1, fetches the lockfile, and runs `scripts/check-workspace.sh preflight`. It is safe to run again. It does not start services, seal a catalog, or copy host credentials.
- Native Cozo/RocksDB builds need `CXXFLAGS` to include `-include cstdint`, and they need `CC=gcc` and `CXX=g++`. On the default image `/usr/bin/c++` is clang++, which does not find `cstdint` for that forced include. The setup script persists these variables for login shells and the `ubuntu` bashrc, and it links `/usr/lib/x86_64-linux-gnu/libstdc++.so` so rustc's bundled lld can resolve `-lstdc++`. `scripts/check-workspace.sh` also sets `CXXFLAGS` itself. Keep `CARGO_BUILD_JOBS=2` on a 16 GB agent VM.
- Smoke checks and tests are manual/on-request under the owner's policy. Do not run them automatically or treat the general `/verify` guidance above as authorization. When requested, `sh scripts/check-workspace.sh smoke` runs `cargo check --locked --workspace`, then `op-core` and `op-plugins` library tests. `verify` is the full fmt, Clippy, and workspace test gate and also requires an explicit request.
- The Cloud Agent kernel has no `btrfs` filesystem and no `/lib/modules`. Snowball is a session ledger vectorized at the end of the session, so do not add a btrfs fixture to satisfy snapshot tests. The snowball snapshot tests were removed with that surface on 2026-12-14.
- Do not start the control plane here. `op-web`, the gRPC bridge, OVS, catalog seal, and runit need the Artix host, the sealed blob catalog, and identity state. `op-plugin-lint` can read plugin source without those services.

## Malkovich branch policy (owner, 2026-12-14)

This independent repository has exactly four branch roles. The old repository's
Kiroween branch name and rulesets do not apply here.

- `main` — authoritative release line. Keep `golden-459` pinned to the original release.
- `dev` — default checkout for everyday development and integration.
- `event` — hackathons only. Do not create per-event branches.
- `feature` — isolated feature development or debugging. The owner must approve
  each session. One LLM at a time; no parallel agents or delegated work there.

The owner launches `scripts/feature-session.sh AGENT [ARG ...]` from `dev` and
confirms the prompt personally. Agents must not approve themselves. The command
runs in the sibling `3tchedDbus-feature` worktree, leaving `dev` available.
Exit the foreground agent to release the reservation. Preserve existing work
for the next handoff. Do not check out `feature` directly or reuse a previous
approval. The lock coordinates worktrees of this clone, not independent clones.
Push to origin after every completed task on the permitted branch.

Before starting work, run `scripts/branch-policy.sh`. If it reports a violation, stop and report it
instead of working around it. Archiving a branch to a tag is safe. Deleting a local off-policy branch
in use by another worktree is allowed (owner, 2026-11-09): archive it as `archive/<branch>`, detach that
worktree (`git -C <worktree> switch --detach`, which keeps its files and uncommitted changes), then
delete the branch; `scripts/branch-policy.sh --apply` does this. Never remove the worktree itself.
Deleting a remote branch still needs an explicit owner approval. The `.githooks` directory refuses
commits and pushes to other branches; `git config core.hooksPath .githooks` must be set in the clone.

## Ingress, tracker and egress (owner, 2026-11-22)

- The door is the sole ingress. Every tool/method call, whatever its origin or
  caller (door CallMethod/Mutate/SetProperty, FUSE, PluginV1, agents, workflows,
  workstacks, nested calls, the exchange point), enters `Runtime::call`
  (`crates/op-grpc-bridge/src/runtime.rs`).
- The execution tracker is the sole gate before real egress: core operations
  and `BackendContext`s exist only in `Runtime::call_owned`, after the tracker
  commits `Running`; backend dispatch (D-Bus, FUSE, network, provider/LLM,
  tunnel effects) happens only there.
- The tracker's `ReceiptCompleted` commit and the sled ledger append are one
  action (`runtime_checkpoint.rs` `checkpoint_record` ->
  `runtime_sled_ledger::append_from_tracker`, the sole writer). Personal-mode
  calls, personal namespaces and soul writes are filtered inline and never
  reach the sled or its vectors.
- Enforced by `crates/op-grpc-bridge/src/tracker_hub_tests.rs`; do not add a
  second path. Spec: `.kiro/specs/identity-chat-interface` Requirement 34,
  tasks 27.7.
