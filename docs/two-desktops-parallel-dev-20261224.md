# Two Knoppix desktops in parallel — collision map and the seam, 2026-12-24

Scope: two desktops exist and share one identity — the **VPS install** (a real Linux
install, `deploy/seed` + `deploy/provisioning`) and the **container desktop** (the
token-streamed canvas, `docs/xfce-render-loop-handoff-20261224.md`). Both are days
old and under active development. Goal: parallel development that cannot collide,
with the identity shared.

Sharing one identity between two desktops is unusual but intended — a normal shape
of this system, not a temporary hack. So nothing here tries to eliminate the sharing
to make the topology tidy; where a point is unresolved it is marked awaiting the
owner (§7).

Source and live-state only; no code changes. Source paths are relative to
`/srv/git/3tchedDbus`; UI paths are prefixed `3tched.com/`. `[UNVERIFIED]` marks a
claim only a runtime check can settle.

---

## 0. First, what is not a collision

Three things are shared **by definition** and must not be "separated" — they are
how the identity works:

| Shared thing | Why it cannot be a seam | Evidence |
|---|---|---|
| **the host's SHM blobs** | the catalog is host state (`/dev/shm/opdbus/plugin-blobs`, `state/`); a container reaches it through its mount, so the container's own `/dev/shm` is only scratch (`/dev/shm/3tchedfs`) | `source.rs:18-19`; `store.rs:16` |
| **the mounts** | a mount is a mirror of those blobs, not an instance, not a copy, not a namespace. Mounting twice is free; both mounts show the same objects live | `namespace.rs:687-701` reads through the mount per open — no snapshot |
| **the identity** | the identity *is* a WireGuard keypair: principal and session are derived from it | `runtime_desktop.rs:57-59` (`derive_principal_id`, `derive_session_id`) |

So both runs read and write the same blobs, through whatever mirror they hold. A
blob is the single meeting point, and **two runs editing one blob is the real
safety question** — answered by the existing admission and receipt, not by
separation: every write is a call file bound to the blob's own `schema_hash`, a
capability check, and a terminal receipt (`fuse_fs.rs:1594-1634`, `:1250-1295`,
`mounted.rs:200-213`). A blob cannot take a second shape just because a second
run exists.

Per-identity paths are the only scoped storage worth naming, and they already
exist: `/run/opdbus/ct/<instance>` (`op-perspective-tls-projector.rs:33`,
`runtime_identity_native.rs:279`, `runtime_misc_session_bus.rs:34`) and
`/dev/shm/opdbus/state/.bridge-private` (`core_persistence.rs:298`). Both are keyed
by instance or workspace, not by host.

---

## 1. The real constraint: single-instance assumptions

This is the list that decides the design. Everything below assumes **one container
per identity**.

| # | Assumption | Site | Severity |
|---|---|---|---|
| 1 | the identity's sled names exactly one instance, and the desktop is only valid for it — `human_workspace` reads `sled.instance`, requires `user.opdbus.session_id` and `user.opdbus.wireguard_public_key` on that instance, and checks the key derives the principal and session | `runtime_desktop.rs:36-58` (`:50-59`) | high — a second container is "not the workspace" |
| 2 | the sled's resolved workspace is `(instance.name, volatile.uuid)`, and the desktop `Owner.native_uuid` is that uuid; the binding must match it | `runtime_desktop.rs:96-107` | high — second container has a different uuid, so a different `Owner` |
| 3 | rename asserts `count() == 1` over instances carrying the session id — "native session has more than one container binding" | `runtime_identity_rename.rs:29-40` | high, blocks rename only |
| 4 | `Key = (principal, native_uuid)`; a claim refuses when the key is already held (`AlreadyInUse`) | `desktop_capacity.rs:21-30`, `:250-263` | **low** — keyed per container, so two containers do not collide here |
| 5 | `identity_instance_matches` requires the instance config to carry the sled's session and key | `identity_binding.rs:47-65` | medium — satisfied by both only if both carry the same pair |
| 6 | the instance `disk` source is `/run/mounts/by-container/<name>/3tchedFS` — one mount per name | `native_policy.rs:130` | low — names differ per container |
| 7 | one catalogue per browser carrier; the binding pins `carrier_schema` and revalidates per request | `runtime_fuse/desktop.rs:109-124`, `:210-225` | low — per carrier |

Read together: the desktop machinery is already per-container (4, 6, 7). What is
*not* is the identity projection (1, 2, 3, 5) — it assumes the identity names one
instance, and it resolves that through the sled.

**[UNVERIFIED]** whether two containers can both carry `user.opdbus.session_id`
and the same `user.opdbus.wireguard_public_key` today without the sled picking one
and the other silently failing `human_workspace`. That is the single most important
runtime question in this document: it decides whether (1) and (2) are a switch or a
rewrite.

---

## 2. Host-global collisions

Only host-global things can collide. Guest units live in each container's own
systemd, so they are listed as already scoped.

| Item | Scope today | Where |
|---|---|---|
| `op-grpc-bridge` runit service (host) | **host-global**, one only | `deploy/runit/op-grpc-bridge/` |
| `op-web`, `op-web-entry` runit services | **host-global** | `deploy/runit/op-web*` |
| 120 runit service names in total | **host-global** by construction | `deploy/runit/` |
| listener `127.0.0.1:8090` | host-global | `deploy/runit/op-grpc-bridge/run:164` |
| listener `:8443` (door UI), `:8080` (web entry), `:844` (ZeroClaw runtime) | host-global | `op-web/run:38,44,46`; `op-web-entry/run:3`; `op-grpc-bridge/run:115` |
| ready files `/run/opdbus/runit-ready/*` | host-global, one dir | `boot-net-summary/run:20-21`; `chatbot-identity/run:7`; `op-grants-materializer.rs:33` |
| `desktop-agent.service`, `desktop-workspace.service` | **guest-scoped** (each container's systemd) | `desktop_agent.rs:40`; `desktop_launch.rs:12-14` |
| `/run/opdbus/ct/<instance>`, `.bridge-private` | identity-scoped already | §0 |
| picker alias `opencode.go_<agent>` | derived per mode/agent, not stored host-globally | `gateway_picker.rs:173-186` |
| `config.toml [agents.*]` keys | per ZeroClaw instance, i.e. one per rootfs | `gateway_chat.rs:70-80` |
| pool `3tched-pool` and its FSID | **host-global**, asserted exactly | `deploy/provisioning/lib.sh:507-511` (`require_guest_pool`) |
| mount names `3tchedFS` / `threetchedFS` | mirror identity, not storage | `namespace.rs:33-61` |

The count is small because most of the surface is inside a container. What is
host-global is the *host service set and its sockets* — one per host — plus the one
pool.

---

## 3. The seams

The single key that separates the two runs is **which identity view a run opens
with, and which host endpoints it binds** — not the data. Both runs may hold a
mirror of the same blobs at once and must, since that is the identity.

| Seam | For | How |
|---|---|---|
| distinct host endpoints | both runs on one host | give each run its own service instance + port pair, derived from one base name (bridge/pool/ports/family), instead of duplicating `run` |
| distinct pools | VPS vs container volumes | `3tched-pool` is hard-asserted (`lib.sh:507-511`); a second pool needs a parameterized `require_guest_pool` |
| distinct images | VPS install | `images/@<name>` under the same pool, published by `deploy/seed/make-systemd-seed.sh` (`:15-24`) — never reuse `@seed` |
| distinct staging | VPS build | `guest-staging/<label>` is already fresh-only (`make-systemd-seed.sh:22-27`) |
| per-identity mount path | each run's own view | `/run/mounts/by-container/<name>/3tchedFS` (already the instance source, `native_policy.rs:130`) |
| distinct worktrees | source | `git worktree` is already the working habit — 9 worktrees present, `git worktree list` |

Rule to hold: **one key, two derivations.** The VPS run and the container run differ
by that key and derive everything from it — pool, stage name, unit suffix, port pair,
mount path. Nothing is duplicated per shape.

---

## 4. Dev workflow

| Concern | VPS install | Container desktop |
|---|---|---|
| where built | host tree; runtime composition belongs to the storage owner, never to image publication (`make-systemd-seed.sh:2-3`) | same tree; only the guest side changes |
| release | `deploy/seed/make-systemd-seed.sh check|publish @<base> @<name>`, then `deploy/provisioning/{10,18,25}` — receipt at `18-stage-running-root-seed.sh:129` | `./dev-release.sh --apply` |
| what changes | host binaries, seed overlay (`deploy/seed/rootfs/`) | guest-only: `crates/op-grpc-bridge/src/desktop_*`, `_3tched-fs` |
| broker changes | **land on the host** — the container never holds the catalog | n/a (reached through the mount) |
| feature isolation | branch + own worktree, publish to a private image name | branch + own worktree, `dev-release.sh` |
| reaching one shape only | private `@<name>` never activated on the container's path | `dev-release.sh` swaps the host build; a VPS image is untouched until published |

So: a feature branch reaches **one** shape by being released through that shape's
path and by naming a private artefact there — never by toggling a flag both read.

Proof of no collision, before and after each release:

```sh
ss -ltnp | grep -E ':(8090|8443|8080|844)\b'      # one owner per port, expected pid
sv status op-grpc-bridge op-web op-web-entry        # host set runs once
ls /run/opdbus/runit-ready/                         # ready files from one run only
mount | grep -c 'fuse.3tchedFS'                     # mirrors: free to grow, note the count
ls /dev/shm/opdbus/plugin-blobs | wc -l             # catalogue size unchanged by a release
btrfs subvolume show /var/lib/incus/storage-pools/3tched-pool/images/@<name>
```

`mount | grep -c` is a *note*, not an assertion — a rising count is not a fault (§0).

---

## 5. Acceptance

The two run side by side on one host, one identity, no interference:

- [ ] `ss -ltnp` shows exactly one listener per port, each owned by the expected process
- [ ] `sv status` for the host set: all `run`, none twice
- [ ] `/run/opdbus/runit-ready/` holds only the running run's files
- [ ] blob count under `/dev/shm/opdbus/plugin-blobs` identical before and after both boots
- [ ] both runs hold a mirror: `/run/mounts/by-container/<name>/3tchedFS` present for each, distinct mount ids
- [ ] a chat **turn** on each returns a receipt with `completed`
- [ ] a desktop **open** on each: container run reaches `active` and renders; VPS run same, and neither opens the other's
- [ ] `browser_desktop` phase per identity is not `attached` on both at once unless both are genuinely attached — record which
- [ ] a write on one (e.g. `browser_desktop.set_mode`) is visible to the other's read of the same blob
- [ ] `git worktree list` still shows both branch worktrees; neither has the other's uncommitted files

---

## 6. Looks off, is not

This project is unconventional on purpose and much of it is transport. A newcomer
"fixing" the weirdness is the main risk here — asking is welcome, a silent rewrite
is what hurts.

| Looks wrong | Is intentional, because |
|---|---|
| the filesystem is the API — a "call" is a file write | the mount is how the identity does its own I/O as itself; writes are admitted and receipted per blob (`docs/xfce-render-loop-handoff-20261224.md` §C) |
| the same files are both the state and the transport | the FUSE FS is transport *and* runtime at once: it is neither a mount of something else nor a message bus beside a store. Rarely done, intended here |
| two desktops on one identity | a normal shape of this system, not a temporary hack (§0); do not tidy the sharing away to make the topology look regular |
| mounting the same FS repeatedly | a mount is a mirror, not an instance; both may hold one at once (§0) |
| blobs in host `/dev/shm`, container `/dev/shm` nearly empty | the host blobs are the only truth; the container's shm is scratch (`store.rs:16`) |
| no config file to trust | `config.toml` is the binary's artefact; the read belongs through the pass-through (§0 of the handoff doc) |
| D-Bus sockets are fine, browser and network sockets are not | D-Bus is the identity's own bus inside the mount; a browser socket is a substitute for state that should be read |
| "the desktop" is not video | XFCE state is json-render over blob state; pixels are the fallback only (§D.4 of the handoff doc) |
| the chat is the delivery, not a panel on a page | one shell load, then stream chunks; there is no document after load (§D.3) |

---

## 7. Five collisions that need an owner decision

Each item below is **awaiting the owner** where it is unresolved. Until it is
decided, this document keeps the two runs sharing one identity rather than
proposing a split to make the picture regular — the sharing is a shape of the
system, not a defect (see §6). Where a decision is pending, the row says so and
nothing in §3 or §4 may be read as already chosen.

1. **Identity projection.** Does the identity gain a second workspace slot, or does
   the VPS carry its own keypair (making it a second identity, not a shared one)?
   Everything in §1 hangs on this. `[UNVERIFIED]` today's runtime answer.
2. **One host or two.** Is the VPS a container on this host, or a real VPS with its
   own host-global set? If it is one host, §2's service and port seam is mandatory;
   if two, most of §2 disappears.
3. **`3tched-pool`.** Keep the single hard-asserted pool for both, or parameterize
   `require_guest_pool` for a second? Currently hard-coded to one FSID
   (`lib.sh:507-511`).
4. **Rename.** `runtime_identity_rename.rs:29-40` refuses more than one container per
   session. Accept "rename blocked while both run", or relax it — the owner's call,
   because relax is a real change to an identity invariant.
5. **Which shape owns releases.** One repository, one `dev` branch: is the container
   desktop allowed to consume a host build that a VPS image has not taken, or must
   each shape pin its own release id? Pin-per-shape is safer but adds bookkeeping
   the owner has so far avoided.

**Status: awaiting decisions 1–5.** §1's single-instance list is evidence, not a
verdict; §3's seams are the candidates that survive once 1 and 2 are answered, and
§4 is written so either answer works.
