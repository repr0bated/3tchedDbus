# Release overlay audit — 2026-12-24

Malkovich, read-only audit. Nothing on storage was changed. Paths, counts and
mounts are from this host on 2026-12-24 unless marked `[UNVERIFIED]`.

Written for a senior system administrator — 35 years in IT, two years on this
project — not for a Rust reader: real paths, the command to run, the receipt it
leaves, and what a good result looks like.

Specs are the **stated intent**; code is the **fact**. Where they disagree the
disagreement is its own gap row (`S*`), not a resync instruction.

## Verdict in one line

The design is specified and half implemented, in two halves that do not meet.
The volume exists (`/mnt/@upper`, subvol 259) and holds both host releases and
container payloads, but only the container half uses `send | receive`
(`deploy/provisioning/15-publish-guest-runtime.sh`); the host half snapshots the
whole build OS and mounts one hub overlay with no transfer at all
(`deploy/lib/golden/golden.sh:346`) — while the host spec
(`.kiro/specs/release-overlay-target-rotation/requirements.md:1-30`) says
"OverlayFS directly at the host target directories" and "transport stays Btrfs
send/receive". **G0 is that divergence.**

Worse, the additions overlay is today also the base: the live lower is a
snapshot of the full build OS, 124 GiB including 82 GiB of cargo target, so
nothing composes against a stock base. The declared base
`/opt/op-dbus/overlay-base` is empty, read-only and unused as a base.

## Specs consulted

Read for this audit. Each is authority only for the sentence cited.

| Spec | Relevance | State of its tasks |
|---|---|---|
| `release-overlay-target-rotation/requirements.md:1-30` (why), `:347-435` (R1 targets), `:435-464` (R2 read-only, no upper), `:517-605` (R5 intent/rollback), `:950-983` (R13 interfaces), `design.md:51-70` (target table), `:133-149` (O2 grants), `:157-164` (O4 current) | the host target mechanism, verbatim the owner's design | all of `tasks.md` unchecked (`Phase 0`–`3`) |
| `subsidiary-container/requirements.md:180-215` (Req 5 devices, Req 6 read-only base + overlay volume + reset, Req 7 snapshot/rollback), `design.md:139-153` | the only stated **container** overlay/rollback contract — but for LXD subsidiaries, not for our guests | unchecked |
| `zeroclaw-gateway-chat/requirements.md:155-171` (Req 2.8 provider credentials "written by the release … from the root-owned secret files") | chat/DevOps secret carriage | unchecked |
| `container-chat/requirements.md:55-79` (container owns chat, threetched binary, gate inside) | what a chat container must hold | unchecked |
| `provisioning-system-subsidiary/requirements.md:47,91` | names the seed and overlay as out of scope, i.e. assumes them | — |

No spec covers: a container addition member of a release, the control plane's
own dependency set, host base purity, or a release record with a target kind
(see the `S*` rows).

## What exists, exactly

### Volume and naming

- One Btrfs volume carries additions: `/mnt/@upper` (top level 5, subvol 259):
  `golden-release-*/{os,upper,work}`, `guest-payloads/<version>/payload`,
  `catalog-before.*/data`, `golden-state.json`, `golden-transaction.json`.
- `@upper` is the builder row (`golden.sh:46` `ROOT`); the slot dir is
  `/mnt/@opdbus-system-a` (`golden.sh:47`, subvol 293, writable) with the source
  checkout and warm target bound in.
- `/opt/op-dbus/overlay-base` (subvol 281) is `ro=true` and **empty**.
  `crates/op-deployment/src/bin/release/fs.rs:226-267` verifies exactly that
  (empty, root-owned, xattr-free, read-only, on the configured parent) and then
  uses it only as the *second, empty* lower of a detached overlay
  (`fs.rs:272+`, caller `mounts.rs:195-205`).
- No `/opt/op-dbus/current`, no `/opt/op-dbus/releases/` — as the spec's O4
  recommends (`design.md:157-164`), and contrary to `AGENTS.md:224,236,266`.
- Live selection is `/opt/op-dbus/os-release/state.json` (live id 291,
  `readonly:true`, commit `275d4d2`) and `/mnt/@upper/golden-state.json`
  (live 587, rollback 585).

### Host path — snapshot, never transfer

`deploy/lib/golden/golden.sh`:

- `do_cut` runs `btrfs subvolume snapshot -r "$WORK" "$directory/os"` (`:346`) —
  the entire build OS, including `/opt/op-build/target`, `/opt/op-build.src` and
  retained old source copies.
- `mount_one` (`:399-410`) builds `lowerdir=<release>/os, upperdir=<release>/upper,
  workdir=<release>/work`; the upper is created empty and stays empty on this
  host. One hub mount, not per-target mounts.
- Live mounts (`findmnt`): `/run/opdbus-os-live` and `/run/opdbus-os-golden`,
  both `overlay`, same options; `boot-golden.sh:31-41` binds golden onto live.
- `do_dev_release` (`:434-446`) and `do_deploy` (`:417-423`) reach `do_cut` →
  `do_catalog_prepare` → `deploy_candidate`. **No `send`, no `receive`**
  (`:100-101`, `:429-430`).
- Binaries are then copied out of the live lower into
  `/usr/local/libexec/op-dbus/releases/<rid>/bin` and symlinked
  (`activate.sh:61-66`, `:154-156`, `:264-292`; artifact dir
  `build-receipt.sh:7`). Nothing execs through the overlay.

Composition, measured: 124 GiB total; `opt/op-build/target` 82 GiB;
`usr/share/op-dbus` 3 GiB (`plugin-blobs` 64 MiB);
`usr/local/share/op-browser-ui` 2 MiB. `etc/op-dbus` and `etc/opdbus` are
**absent from the snapshot** (`/mnt/@opdbus-system-a/etc/op-dbus` does not exist
either), so config, secrets and grants never travel. Only
`usr/share/op-dbus/etc/opdbus/enabled-services` exists as staged config.

### Slot kit — spec's mechanism, implemented, idle

`crates/op-deployment/src/bin/release/*` implements the spec: per-target
lower-only read-only overlays (`mounts.rs:148-160`, `:186-220`), release
identity verification (`transfer.rs:22-36`), pinned static `btrfs` receiver
(`transfer.rs:176-208`, `/var/lib/opdbus-release/receiver.json`), journal and
`install_received` (`transfer.rs:504`) with "the active slot cannot be replaced"
(`:508`), verbs `deploy|activate a|b|rollback|abort|reset`
(`op-release-launch:17-24`).

Idle: `slots.json` has `"active":null,"previous":null`; no target is mounted
(`findmnt` has none of `/usr/local/libexec/op-dbus/bin`, `/usr/share/op-dbus`,
`/var/lib/opdbus/plugin-blobs`); `activate-golden.sh:12-14` says the kit "is not
invoked from here". Its targets are host paths only — no container target
(`slots.json` a.targets: 7 host paths).

### Container path — real send/receive, then a copy

`deploy/provisioning/15-publish-guest-runtime.sh`:

- Builds an addition member from an approved artifact root: guest binaries
  (`3tched-fs`, `op-grpc-bridge`, `op-identity-accept`, `op-tunnel-door`,
  `zcall`, `op-guest-backend`), guest UI, catalog, systemd units, a whitelist of
  `/etc/op-dbus/env` templates, NextDNS (`:12-16`, `:100-160`).
- Read-only member, then transfer:
  `btrfs subvolume snapshot -r "$stage" "$send/payload"` and
  `btrfs send "$send/payload" | btrfs receive "$receive"` (`:174-181`); send
  side `/mnt/@upper/guest-payloads/<version>` (`:60`), receive side
  `/var/lib/incus/storage-pools/3tched-pool/guest-payloads/<version>`
  (`lib.sh:6`).
- Receipt `phase:"received"` with manifest sha, source UUID, received id
  (`:182-186`); `select` writes `guest-payloads/current.json` with pinned libs
  and glibc (`:41-58`); `check` validates a candidate first (`:28-40`).
- Application is a **reflink copy into the writable rootfs**
  (`crates/op-container/src/runtime/inventory.rs:114-155`), deleting unexpected
  UI/catalog assets on upgrade (`:125-134`) and preserving instance settings
  (`:139-146`). The base rootfs is touched; it is not left bare.
- Version = first 16 hex of the execution sha (`:60`).

Live: six send-side payloads (`/mnt/@upper/guest-payloads/{d5881…, c6e55…,
f3243…, b68a4…, 811e3…, 18ecb…}`), **and no receive side at all** —
`3tched-pool/guest-payloads`, `.provisioning`, `.mounts` are missing after the
pool was recreated on 2026-12-23. Containers: `Gnoppix`, `Malkovich` running;
`Jeremy`, `Malkovich-retired-20261222` stopped.

### Seed

Stock-guest guarantee exists only for guests:
`crates/op-container/src/runtime/layout.rs:48-82` refuses an OS source
containing `/etc/op-dbus`, `agent`, `resolv.conf`, the browser UI or
`/usr/share/op-dbus`, an unempty `machine-id`/`hostname`, or a non-`!` shadow
entry. Seeds `images/@gnoppix-tls-563-r3` and `images/@ubuntu-resolute-clean`
are `distro_only: "true"`.

The host base is uncovered: `/opt/op-dbus/os/@release-base` already carries
`etc/op-dbus/env` and `usr/share/op-dbus/threetched-manifests`.

### Legacy per-container overlay (written, dead pool)

`deploy/scripts/sync-instance-upgrade.sh` has the shape that is missing: per
container `container_root` overlay with read-only `seed_layer` and received
`upgrade_layer` (`:86`, `:300-312`), ro snapshot (`:392`),
`btrfs send -p … | btrfs receive` (`:394-400`), pair receipt with
`paired|send-intent` phases (`:100-126`). It targets the **removed**
`identity-roots` pool (`:4`, `:44` asserts UUID `a1ab7b42…`; the live pool is
`3tched-pool`, `b6a13d79…`).

## Inventory — what a release must carry

A = travels in the additions volume, B = baked into seed/base, C = still
hand-copied per host (**the defect**), Spec = present / partial / missing.

| # | Artifact class | A | B | C | Spec |
|---|---|---|---|---|---|
| 1 | Host binaries | yes, as `opt/op-build/target/…/release` inside the snapshot, no transfer | no | — | partial — `design.md:51-70` lists `bin` as a target; the delivered path is the target dir |
| 1g | Guest binaries (six, `:112-120`) | yes, payload member; received and selected 2026-12-24 | no | received tree is then copied into each rootfs | partial — `subsidiary-container` Req 5-6 only |
| 2 | runit units `sv/<service>/run`, `/etc/sv`, activation table | partial — table drives the host swap; `sv/` absent from the 2026-12-24 snapshot | no | enabled-symlink set on host | absent — no spec for the enabled set |
| 2g | Guest systemd units + drop-ins | yes (`deploy/seed/rootfs/etc/systemd/system/*`) | no | — | partial — `subsidiary-container` Req 8 is runit, not systemd |
| 3 | `/etc/op-dbus/env/<setting>` | **no**; guest: 2 templates + 4 synthesized settings (`lib.sh:655-675`) | no | host 107 files, guest 7–8 | missing — one-file-per-setting rule is only in `AGENTS.md` |
| 4 | `/etc/op-dbus/secrets/<name>` | **no** | no | host 77 files, guest **0** | partial — `zeroclaw-gateway-chat` Req 2.8 says the release writes provider credentials from root-owned secret files; no carriage spec |
| 5 | `/etc/opdbus/capability-grants.json` | **no** — neither live nor staged (`design.md:133-149` G1 wanted `usr/share/op-dbus/etc/opdbus/`) | no | yes, plus `grant-proposals/` and dated backups | partial — O2 is an open decision; code sits on G2 without the file |
| 6 | Seeds: stock OS subvolumes, `@release-base`, `images/@*` | partial — seed subvolumes live outside the addition | yes (seeds are the base) | `@malkovich-reprovision-20261221` is a per-guest snapshot used as a seed | partial — stock purity spec'd for guests only (`layout.rs:48-82` is code, not spec) |
| 7 | Staged UI (`dashboard`, guest `op-browser-ui`) | yes | no | — | present — `design.md:61` |
| 8 | Sealed catalog (`plugin-blobs`, `.manifest.json`) | yes, copied, never resealed (`build-golden-payload.sh:345-364`) | no | reseal is a manual `opblob seal-shm && persist` | present — `design.md:51-70` |
| 9 | Graphs/provenance (`usr/share/op-dbus/{graphs,etc,ui-manifests}`) | yes | no | — | present |
| 10 | Control-plane inputs `/etc/op-dbus/{environment,decoy-network-client.env,tls/*,decoy-native/*,model-providers.toml,chatbot-system-prompt.md}`, `initialize-local-human` | **no** | no | yes, read by `deploy/runit/op-grpc-bridge/run:81,82,93,181,182,206,207`; `initialize-local-human` absent | missing — no spec names the control plane's own set |
| 11 | Chat/DevOps inputs `secrets/{opencode-api-key,cheaper-inference-api-key,threetched-runtime-token,identity-mcp-*}`, gateway config, `op-chat-shell` | `op-chat-shell` host: yes, as a projection (`activate.sh:162-164`); rest **no** | no | yes (`identity-gateway-config.sh:32-37`, `identity-agent.sh:20,37`, `40-verify.sh:15`) | partial — Req 2.8 only |
| 12 | `/var/lib/threetched` (ZeroClaw config dir) | no | no | yes, per guest | partial — `zeroclaw-gateway-chat` Req 2.1-2.5 |
| 13 | Receipt + rollback for an addition member | host: journal/receipt code exists, idle; guest: receipt + `current.json`, no previous pointer | — | previous selection overwritten, no rollback record | partial — R5 (`:517-605`) is host-only; Req 7 is subsidiaries |
| 14 | Base-purity verifier | guest: `layout.rs:48-82` (code); host: none | — | — | missing — nothing states "base stays stock" for the host |

Non-empty C rows: 1g, 2, 3, 4, 5, 6, 8, 10, 11, 12, 13.

## Gaps, ordered by what breaks a **new** container first

Implementation gap first, then its spec gap where one is missing. *Proposed*
means absent from the tree.

**G0 — one mechanism exists twice.** Host additions are a snapshot + hub overlay
with no transfer; container additions are a send/receive member copied in. Same
volume, two code paths, two id schemes (`golden-state.json` `id/uuid/source_digest`
vs payload `manifest_sha256/source_uuid/received_id`), no target kind. *Status:
diverged.* *Proposed:* one record schema with `kind: host|container`, one stamp,
consumed by `op-release` for host targets and by the guest publisher for
container targets; the guest member becomes a member of the same release.
Owner: `golden.sh` + `crates/op-deployment/src/bin/release/{model,transfer}.rs`.
*Spec:* partial — `R1` fixes host targets and `design.md:51-70` fixes the host
list; nothing names a container target.

**S0 — the host spec is contradicted by the live entrypoint.** `R1.1-1.3`,
`R7` and `requirements.md:20-22` require target-directory overlays and
send/receive; the live path is one hub overlay at `/run/opdbus-os-live` with no
transfer, upper-layer overlayfs (`golden.sh:399-410`) and binary symlinks. The
implementing Rust exists and is idle (`slots.json` `active:null`). *Status:
diverged.* *Proposed:* make `golden.sh` call the kit instead of growing a second
transport — after `R13.5`'s independent baseline.

**G1 — no per-container addition member and no mount for it.** The payload is a
full `rootfs/` tree with no target path, so it cannot be mounted; it is reflinked
into the writable rootfs instead. There is no `@upper/guest/<container>` member,
no per-container overlay, no mount point. *Status: absent.* *Proposed:* a
`guest/<container>` target per identity (`lowerdir=<payload>/rootfs`, upper =
that container's writable derivative), mounted before start and recorded with
the member id; re-point `sync-instance-upgrade.sh:86,300-312` at `3tched-pool`
rather than writing it again. Members that would exist:
`Gnoppix`, `Malkovich`, `Jeremy`, `Malkovich-retired-20261222` (four).
*Spec:* missing — must state: member is read-only and per identity; mount point
and layer order; base stays read-only and start refuses a writable base
(`subsidiary-container` Req 6.4 is the model); receipt names member id + base id;
rollback swaps the member only.

**S1 — the only container overlay spec is for a different container class.**
`subsidiary-container` Req 5-7 assumes LXD, an unprivileged subsidiary, an
`/overlay` custom volume and overlayfs inside the guest, while our guests are
Incus, have no `nic` device by design, and receive copies. It states read-only
base + writable overlay + reset-to-base + snapshot rollback that the live
guests do **not** have. *Status: diverged.* Before the copy install is trusted,
the divergence must be either closed or written down as the intended exception.

**G2 — the receive side is gone.** No `guest-payloads/`, `.provisioning/`,
`.mounts/` on `3tched-pool`; `op-container current-runtime` has no
`current.json` (`lib.sh:649-655`), so `30-provision-container.sh:88`
(`require_guest_payload`) fails and a new container cannot be created. *Status:
absent.* *Proposed:* re-publish from the current approved artifact root and
`select`, keep the receipt, and make the receive directory part of pool
provisioning so a pool recreate cannot lose it.

**Closed 2026-12-24 (container half only; the host overlay half is untouched).**
Published and selected runtime `b4c6ab8cdac8fdaa`, manifest
`5865a99ebfee99a93dfc2a7cdb8beb3553385b34102342f55d05c71b714aca7a`, received
subvolume id 286, source UUID `c759371b-809b-e14e-b0c4-d235fe83e6ab`, receipt
`guest-payloads/b4c6ab8cdac8fdaa/receipt.json` (`phase: received`),
`current.json` mode 0600, `op-container current-runtime` now resolves to that
payload. The payload's `op-grpc-bridge` is byte-identical to the artefact the
host runs (`39b4dd547bac3e380af8e7f44d4a8a6a6ce3493a07dd4538285bf7370ec0bcb1`),
so the transport is the same build, not a second one. Three refusals had to be
cleared first, all real defects:

- the pool FSID pin (`b6a13d79…`) was stale and `findmnt -o UUID` prints nothing
  for the pool at all, because it is mounted from `/dev/ublkb3` (ublk, no blkid
  tag). The live FSID is `af3c13af-6a50-4b36-8651-f039772dd970`; the pin and the
  read method are fixed in `deploy/provisioning/lib.sh:5-13`, the check now
  reads the FSID from Btrfs, and `crates/op-container/src/runtime/mod.rs:19`
  carries the same value;
- `op-container`'s inventory did not know the three payload members added by the
  desktop-agent work (`etc/pam.d/desktop-workspace`,
  `etc/systemd/system/desktop-workspace.service`,
  `etc/systemd/system/native-3tchedfs.service`); added, with the PAM entry
  optional so older received trees still inspect
  (`crates/op-container/src/runtime/inventory.rs:21-24,38,40,97-99,183-185`);
- the rebuilt `op-container` was installed into the live release in place (ro
  off, `install`, receipt `.artifacts["op-container"]` updated, ro on) because
  `require_host_tool` pins the tool's hash to the live receipt
  (`deploy/provisioning/lib.sh:544-553`). The live release is no longer
  byte-identical to its build.

`check` had to run against `@ubuntu-resolute-clean`, not against Gnoppix's own
seed: see G6.

**Remaining for G2:** the receive directory still relies on the pool being
present, and `select` still overwrites `current.json` with no previous pointer
(G7).

**G3 — nothing automates the container half.** No reference to
`15-publish-guest-runtime.sh` anywhere in `deploy/lib/golden/`; publish, `check`,
`select` are manual (`deploy/provisioning/README.md:164-175`). *Status: absent.*
*Proposed:* a `guest` verb in `golden.sh` that publishes and checks against the
newly cut release and writes the member into the record, reusing the existing
`receipt.json`/`current.json` as its receipt.

**G4 — the chat/DevOps path is not in the set.** Provider keys, the MCP secret,
the gateway/runtime token, gateway config, the system prompt and `op-chat-shell`
are absent; guests get 0 secrets and 7–8 env files against 77/107, and no
`/var/lib/threetched`. `op-chat-shell` is only projected onto the host. The
control-plane shell route (`chat_shell.rs` → `/run/opdbus/chat-shell.sock` →
`/bin/sh` as root) has no configuration artifact in the release. *Status:
absent.* *Proposed:* a `secrets/` member kind with named, mode-0600, hashed
files (provider keys, MCP secret, token) plus the env files the DevOps route
reads; keep generated values generated. Owner:
`15-publish-guest-runtime.sh:100-118` whitelist and `deploy/runit/op-grpc-bridge/run`.
*Spec:* partial — `zeroclaw-gateway-chat` Req 2.8 already says the release
writes provider credentials from root-owned secret files; it does not say which
files travel, in what member, or with what receipt.

**G5 — the control plane is provisioned from its own snapshot.** Malkovich was
re-provisioned from `images/@malkovich-reprovision-20261221` (receipt
`/var/lib/opdbus-release/malkovich-reprovision-20261221/receipt.json`), not from
`@ubuntu-resolute-clean`, contradicting `deploy/provisioning/README.md:178-181`.
Its inputs (`/etc/op-dbus/{environment,tls,decoy-native,model-providers.toml}`,
`initialize-local-human`) are host-only. *Status: partial.* *Proposed:* the G4
member kinds plus a `control-plane` role flag on the seed choice and a receipt
naming the stock seed, so the snapshot becomes reproducible.
*Spec:* missing — no spec states the control plane's dependency set or that it
starts from stock.

**G6 — the base is neither bare nor verified.** Live lower is the whole build
OS; `@release-base` already holds `etc/op-dbus/env` and
`threetched-manifests/`; nothing checks either. `overlay-base` is empty and
declared, not used. *Status: partial.* Measured 2026-12-24: of the two pool
seeds only `@ubuntu-resolute-clean` is stock (both identity files 0 bytes, no
`etc/op-dbus`, no `agent/`); `@gnoppix-tls-563-r3` carries `etc/machine-id` 33
bytes, `etc/hostname` 37 bytes, `agent/user` and `etc/op-dbus/`, so
`op-container check-runtime` refuses it with `machine identity in OS source`
and every Gnoppix-side approval has to borrow the clean seed as its ABI
reference. *Proposed:* a `base-verify` step modelled
on `runtime/layout.rs:48-82` (fail on `/etc/op-dbus`, `/usr/share/op-dbus`,
`/etc/opdbus` in the base), a `base` record with subvol id, UUID and `ro=true`,
and a release record whose lower is that base instead of the build OS.
*Spec:* missing — R2 fixes read-only layers and "no upper", R3 fixes backing
trees, but no requirement says the **base** must stay stock or be checked.

**G7 — no receipt or rollback for an addition member.** Host journal and
`install_received` exist but are idle. Guest records `phase` + hashes, yet
`select` overwrites `current.json` with no previous pointer (`:41-58`) and a
copied install leaves nothing to un-copy. *Status: partial host, absent
container.* *Proposed:* keep the swapped `current.json` as `previous.json`,
write a rollback receipt naming both members, and reuse the `abort`/journal
shape (`transfer.rs:840+`) instead of a second contract. *Spec:* partial — R5 is
host-only; `subsidiary-container` Req 7 is snapshot-based and for another class.

**G8 — grants have no decided contract and no carriage.** O2
(`design.md:133-149`) leaves G1 vs G2 open and says they cannot both hold; code
implements G2 (never shipped, `activate.sh:166-178` validates) and the
recommended G1 path is not staged. *Status: diverged from the recommendation,
absent as carriage.* *Proposed:* owner picks O2; if G1, stage
`usr/share/op-dbus/etc/opdbus/capability-grants.json` in the release and make it
a rotation input; either way put the grants hash in the receipt.

**G9 — receipts have no shared shape** (G0). *Proposed:* one schema with
`kind`, `target`, `manifest_sha256`, `source_uuid`, `received_id`, `base_id`.

**G10 — documentation contradicts the tree.** `AGENTS.md:224,236,266` name
`/opt/op-dbus/current`; neither it nor `/opt/op-dbus/releases/` exists.
`activate-golden.sh:4-5` promises send/receive and performs none. Fix after G0.

**S2 — every relevant spec is unexecuted.** All of `tasks.md` Phase 0–3 in
`release-overlay-target-rotation` are unchecked, and so are the provisions of
`subsidiary-container` Req 6-7. A spec at that level of detail that was never
run is not evidence about the kernel, the kernel's overlay behaviour under
`mount_setattr`/`MOVE_MOUNT_BENEATH`, or the guests.

## What is already right — do not rebuild

- The volume and its role: `@upper` already holds host releases and guest
  payloads; `guest-payloads/<version>/payload` is a read-only received member
  with a real receipt. Send/receive, `receiver.json`, the static receiver pin,
  journal, `verify_root` and `install_received` all exist.
- Per-target read-only lower-only overlays with a verified empty base lower
  (`mounts.rs:148-220`, `fs.rs:226-267`) and the independent approval gates
  (`first-activation.json`, `receiver.json`, `reset-plan.json`).
- Guaranteed-stock **guest** seed (`runtime/layout.rs:48-82`) with `distro_only`
  metadata and pinned seed UUID/id/metadata sha (`30-provision-container.sh:93-97`).
- Guest payload completeness checks: catalog member set, UI tree hash, ABI and
  glibc pin, binary hashes (`15-publish-guest-runtime.sh:100-149`, `lib.sh:613-647`).
- Two slots with exactly one rollback: `golden-state.json` live/rollback plus
  `prune_releases` (`golden.sh:371-397`), matching `R6`/`R7` intent.
- One file per setting under `/etc/op-dbus/env`, root:root 0600
  (`golden.sh:24-35`).
- The per-container overlay shape already written in
  `sync-instance-upgrade.sh` — needs re-pointing, not rewriting.
- `activate-services.tsv:1-12` and `activate.sh:44-58` stay honest about retired
  services and exclusions.

## Doing it — plain steps

The order below starts with what blocks a new container. Each step names the
proof, so "done" is a file, not an impression. Steps 1 and 2 exist as scripts;
step 3 does not exist yet and is written as the sequence to build.

### 1. Get a runtime back on the pool (G2) — exists

A new container needs a selected runtime. Today the pool has none, so creation
stops at `require_guest_payload`.

```sh
# the approved artifact root is a read-only release tree (a golden-release …/os)
sudo deploy/provisioning/15-publish-guest-runtime.sh "$ARTIFACT_ROOT" \
     "$(sudo sha256sum "$ARTIFACT_ROOT/opt/op-build/execution-receipt.json" | cut -d' ' -f1)" \
     "$(sudo sha256sum "$ARTIFACT_ROOT/opt/op-build/catalog-seal-receipt.json" | cut -d' ' -f1)"
```

Proof, and what to expect: a new directory
`/var/lib/incus/storage-pools/3tched-pool/guest-payloads/<version>/payload`, a
`receipt.json` beside it with `"phase": "received"`, `manifest_sha256`,
`source_uuid` and `received_id`, and the line `received guest runtime <version>
(manifest …); not selected`. The first 16 characters of the version are the
first 16 of the execution hash.

Then check it against the clean seed and select it:

```sh
sudo deploy/provisioning/15-publish-guest-runtime.sh check "$VERSION" "$MANIFEST_SHA256" \
     @ubuntu-resolute-clean "$SEED_UUID" "$SEED_ID" "$SEED_METADATA_SHA256"
sudo deploy/provisioning/15-publish-guest-runtime.sh select "$VERSION" "$MANIFEST_SHA256"
```

Good result: `check` prints nothing and exits 0; `select` prints `selected guest
runtime <version> (manifest …); no guest changed` and
`guest-payloads/current.json` exists at mode 0600. Bad result: `check` names the
missing library, the wrong glibc or a manifest mismatch — stop there.

Nothing is upgraded by `select`. Existing containers keep their copies (gap G1).

### 2. Prove the base is stock before trusting a copy (G6) — exists for guests only

```sh
sudo bash -c 'R=/var/lib/incus/storage-pools/3tched-pool/images/@ubuntu-resolute-clean/rootfs;
  for p in etc/op-dbus agent etc/resolv.conf usr/share/op-dbus usr/local/share/op-browser-ui; do
    [ -e "$R/$p" ] && echo "POLLUTED $p" || echo "ok $p"; done;
  wc -c "$R/etc/machine-id" "$R/etc/hostname"'
```

Expected: every line `ok`, and both files 0 bytes. Any `POLLUTED` line means the
seed carries our additions and the "base" claim is false for that image. The
host base `/opt/op-dbus/os/@release-base` has no such check and currently carries
`etc/op-dbus/env` and `usr/share/op-dbus/threetched-manifests`.

### 3. Mount the addition per container instead of copying it (G1) — does not exist

The sequence, in operator terms, with the proof each step must leave:

1. Record intent for one container name, with the member id and the base id, in
   a receipt file. Proof: the file exists and names both ids.
2. Make the member read-only and keep it aside: `btrfs property set -ts
   <payload>/rootfs ro true`. Proof: `btrfs property get -ts …` prints `ro=true`.
3. Stop the container: `sudo incus stop <name>`. Proof: `incus list` shows
   `STOPPED`.
4. Mount the overlay on the container's root with the member as the lower and
   the container's own directory as the upper — the shape already in
   `deploy/scripts/sync-instance-upgrade.sh:86,300-312`, with
   `findmnt -rn -M /var/lib/incus/storage-pools/3tched-pool/containers/<name>/rootfs`
   showing `overlay` afterwards.
5. Start it and check the gate answers. Proof: `sv`/`systemctl` status inside,
   and the received-member id still in the receipt.
6. Keep the previous `current.json` as `previous.json` so the old member can be
   put back (G7).

Rollback is steps 3, 4 and 5 again against the previous member id, and nothing
else on the base changes.

## How a bare base stays verifiable (target shape)

1. Guest purity — exists as code (`layout.rs:48-82`); the host equivalent is
   missing.
2. Base record: subvol id, UUID, `ro=true`, xattr-free, empty delta from the
   stock image, inside the same receipt that names the member — proposed (G6).
3. Member independence: the member's `source_uuid`/`received_id` must differ
   from the base's, and `install_received`'s "active slot cannot be replaced"
   rule (`transfer.rs:508`) applies unchanged — partially exists.
