# Identity container provisioning (antix1)

Host operator procedures. Publishing a runtime or preparing a distribution
base never provisions an identity or changes an existing container. Admission
and operations on an existing identity are separate, authorized actions.

## How the bridge finds a container (why this exists)

* The host `op-grpc-bridge` scans `/var/lib/incus/storage-pools/$OP_CONTAINER_POOL/custom/`
  for `default_identity-<session>` volumes (`crates/op-grpc-bridge/src/runtime_identity_owner.rs:305-329`).
* For each one (`adopt_identity_volume`, same file `:331-356`) it requires:
  `session_id` in the sled == volume name; **exactly one** Incus instance whose config
  has `user.opdbus.session_id == <session>` (`op-plugins/src/state_plugins/incus.rs:1723-1731`;
  otherwise the warning `session … has N containers, expected one`, `:339`);
  that instance is a container carrying `user.opdbus.wireguard_public_key`, the key derives
  the session; `issued_identity.iid1` verifies against the decoy trust store; `sealed_id`
  equals the SID1. Then it commits the Cozo identity record (`commit_volume_identity`, `:358-408`).
* The bridge can adopt unindexed volumes at startup and when resolving
  `CallerV1.BindCurrentContainer` (`runtime_caller_identity.rs`). Connecting
  to the bus alone neither adopts an identity nor authorizes a call.
* **Re-provisioning an existing identity is not adopted.** Once the Cozo record holds an
  instance, adoption requires the same instance name and the same `volatile.uuid`
  (`runtime_identity_owner.rs:496-499`, `startup import cannot replace an existing native
  identity UUID`). Deleting a container and running `30-provision-container.sh new` with the
  same keys creates a new UUID, so the host bridge refuses it. There is no sealed route that
  re-provisions the chatbot from `@seed` on `3tched-pool`. The sealed `identity_sled`
  `creation_mode: "replace_chatbot"` path (`runtime_identity_owner.rs:1106-1120` →
  `runtime_identity_clean.rs:573-760`) does not create a container. It adopts an existing,
  operator-prepared, stopped instance described by a root-written plan at
  `/var/lib/op-dbus/identity-provision-plans/<session>.json` (`CleanPlan`, `clean.rs:56-79`:
  physical seed device and generation, leaf image, seven member subvolumes, instance and ETag).
  `plan_sha256` is that file's SHA-256, not a preflight output. `native_proof` requires the
  plan's pool to use the `dir` driver (`clean.rs:467-471`); the only plan writer,
  `deploy/scripts/prepare-chatbot-adoption.sh`, targets the retired `identity-roots` GPT layout.
  `inspect_provision_preflight` only reports the expected revision and the previous instance.
  Both methods need the configured chatbot key (`clean.rs:588-592`) and a verified caller holding
  `mut.service.identity-sled.container.provision@v2` with its own committed identity
  (`runtime_identity_seed.rs:84-111`). `upgrade_own_native_root` upgrades the caller's own human
  root and requires `OP_IDENTITY_GOLDEN_*` to already name the new seed
  (`runtime_identity_upgrade.rs:70-78`); it does not move that pin.
* **Control-plane chatbot re-provision from `@seed`.** The one exception to the startup UUID
  fence: when the volume's key and session are the configured chatbot
  (`OP_CONTROL_PLANE_CHATBOT_WIREGUARD_PUBKEY` / `OP_CONTROL_PLANE_CHATBOT_SESSION_ID`), the
  stored native UUID differs from the live one, and Incus has no instance with the stored name
  or the stored UUID (`IncusRootRepairBackend::instance_name_or_uuid_present`), startup import
  rebinds the existing record to the live instance (`runtime_identity_owner.rs`,
  `chatbot_previous_instance` / `chatbot_rebind_allowed`). The rebind is a compare-exchange
  revision with operation id `sled-chatbot-reprovision-<old uuid>-<new uuid>`, logged as
  "control-plane chatbot re-provisioned under a new native UUID". The decoy-issued IID1 and
  `sealed_id` checks, the one-instance-per-session check and the key/actor-class checks are
  unchanged. Every other identity still gets "startup import cannot replace an existing native
  identity UUID". For an approved replacement, retain the original keys, use
  `30-provision-container.sh new` with the approved native name, then restart
  the host bridge (`sv restart op-grpc-bridge`).
* Malkovich is the configured control-plane chatbot. For an existing guest,
  resolve its native name and UUID from the current committed binding. Do not
  infer them from the display name or rename a guest to match it.
  The systemd Ubuntu reference script (`deploy/scripts/provision-container.sh`)
  historically selected `3tchedChatbot`, colliding with an old stopped
  container on antix1 — hence the `NAME` parameter here.
* **Fresh host deployment:** resolve the configured control-plane instance
  from its committed binding. Verify its `opdbus-run` disk’s host `source`
  against the approved device record. Set `DOOR_CA_FILE` for `op-web-entry`
  and `OP_DBUS_GRPC_CA_FILE` for `op-web` explicitly to that source directory
  plus `/door.crt`. Stop if the source or certificate cannot be verified.
  Never construct the path from a display or instance name. Retained
  deployments keep their existing certificate pins and binding history.

## Steps

### Approve Desktop for an existing human container

For `attach_existing_human`, the authorized host operator prepares the private
V5 plan **outside the browser and bridge**. Neither preflight nor
`prepare_container` writes the plan or issues its digest. The chatbot adoption
script is not a human plan writer.

1. Review the human's choice against the preflight revision and native instance.
   To approve **On demand**, include `"desktop_mode": "on_demand"` at the top
   level of the V5 plan **before hashing it**. `"desktop_mode": "off"` or an
   omitted field means **Off**. Leave historical plans unchanged.
2. Keep the approved plan in the root-owned file
   `/var/lib/op-dbus/identity-provision-plans/<session>.json`. Compute SHA-256
   over its **exact bytes**, including any final newline. Supply only the digest
   as `plan_sha256` for confirmation, not the private plan or instance data.
3. Confirm `provision_container` with the same `desktop_mode` as the plan.
   A mismatch is rejected. If the choice changes after approval but before
   attachment, review a fresh plan and supply its new digest. Replaying a
   committed attachment does not change the current desktop policy.

### LXD subsidiary from the golden snapshot

```sh
OP_UI_LISTEN="$GUEST_TLS_ADDRESS" ./deploy/provisioning/30-provision-container.sh \
    --subsidiary "$PARENT_PRINCIPAL_ID" --name kiroween --pubkey "$PUBLIC_KEY" \
    --image "$IMAGE_FINGERPRINT" --seed-uuid "$SEED_UUID" --dry-run
```

The image must already be published privately in LXD from the golden live
snapshot. Its seed UUID (or named template) must match the private image.
Remove `--dry-run` to create the stopped instance through the mounted `lxd`
plugin and assign its browser port. The subsidiary has a managed root, its
own sled, a private `/run` and the read-only browser socket. It stays pending
until its own identity is admitted.
After admission, grant policy can assign the child principal to
`$SUBSIDIARY`. Root inside the subsidiary is UID 0 in that container's own
user namespace. The isolated ID mapping keeps that authority inside the
container.

| Authority | Scope |
|---|---|
| Guest UID 0 | Manage local users, packages, services, and files on the subsidiary's writable volume. |
| `$SUBSIDIARY` | `cap.identity.sled.self.read@v1` for the admitted child principal's own identity. The group name and LXD labels confer no authority by themselves. |
| Application access | Grant exact capabilities to the child principal after checking its approved scope. For example, the sealed `json_render.read` capability covers reading and validating the UI schema. Keep it separate from the baseline group. |
| Host operator | Provision, attach devices and networks, admit the child identity, assign memberships, start, snapshot, and roll back through the sealed operations. |

Check each application grant against the parent allowance and the child's
required methods. Broad capabilities such as LXD instance management, host
shell, secrets, grants, and network administration belong outside this group.
An own-instance management capability would need server-side validation of
the verified identity against the target on every call before it could be
granted.

Pending instances have a read-only root disk, no inherited profiles or
additional devices, an isolated ID map, and a start lock. The provisioner
disables nesting, the LXD guest API, and syscall interception, and sets
limits of 2 CPUs, 2 GiB hard memory, and 512 processes. It reads the expanded
instance configuration back after creation.

Admission is a separate step. Before lifting the start lock, verify the
child's own Decoy-issued identity, attach its writable overlay and
identity-bound 3tchedFS projection, and verify any dedicated OVN egress
against the backend deny policy. Keep host management sockets and parent
storage outside the subsidiary. The creation command does not perform
admission or start the instance.

`tests/mock-lxd.sh` is an offline fixture for the image lookup, stopped
creation, operation wait, and instance readback. It reads a fixture
`image.json` and writes `instance.json` under `LXD_MOCK_FIXTURE`. Its
responses are marked `mock: true` and carry no live admission.

## Guest runtime distribution

The organization controls two independent pins: a **clean distribution
base** and a **received systemd runtime manifest SHA-256**. These are root
deployment settings, not choices exposed to a user. The control-plane target
is Ubuntu 26.04 Resolute Raccoon with systemd. The separate Gnoppix AI
target needs authenticated media and the actual AI packages; the public
Core XFCE ISO does not establish that. A clean base contains no 3tched
runtime, user data or assigned hostname. `10-seed-acquire.sh` is a general
acquisition utility, not proof of eligibility. See the
[base requirements](../seed/README.md).

1. On the artifact producer only, run
   `sudo ./deploy/provisioning/15-publish-guest-runtime.sh ARTIFACT_ROOT EXECUTION_SHA256 SEAL_SHA256`
   with the approved immutable artifact directory and reviewed execution
   and catalog-seal receipt hashes. It validates the six guest programs,
   container SPA, catalog, pinned NextDNS archive and systemd templates.
   Only those guest files, configuration and a manifest enter the new
   read-only Btrfs snapshot. The OS, build tree and credentials never enter
   the send stream.
2. The receiver retains `guest-payloads/<version>/payload` outside `images/`
   on `3tched-pool`. Keep the printed `GUEST_PAYLOAD` and
   `GUEST_PAYLOAD_SHA256` together in the root-controlled deployment policy.
   Verify the received subvolume and manifest against the approved hash,
   not an untrusted hash supplied with an image. `receipt.json` beside the
   payload records the transfer. No release-slot selector or build machine
   is needed to consume it.
3. For an authorized private composition, pin the approved base UUID and
   generation and the separate runtime path and manifest digest. From a
   root operator shell at the repository root with these pins set, use a
   fresh staging label:
   ```sh
   BASE_UUID="$BASE_UUID" BASE_GENERATION="$BASE_GENERATION" \
     GUEST_PAYLOAD="$GUEST_PAYLOAD" GUEST_PAYLOAD_SHA256="$GUEST_PAYLOAD_SHA256" \
     deploy/seed/make-systemd-seed.sh compose @ubuntu-resolute-clean @ubuntu-resolute-deployment
   ```
   This assembles `guest-staging/@ubuntu-resolute-deployment/rootfs` with
   private writable isolation. The installer reflinks and verifies runtime
   files without changing either source. Do not publish a precomposed image
   as a distribution base. The native identity owner supplies the hostname,
   devices, trust and identity at admission.

A successful transfer or private composition is not proof of working DNS,
network access, mounted views or identity admission. Retain the prior OS
and runtime pins for rollback.

### Separate identity lifecycle operations

`30-provision-container.sh new` refuses clean labels, `distro_only` bases
and unprepared roots before any identity or Incus action. It is not a
composition command. These procedures apply to already prepared roots and
existing identities under the corresponding authorization.

| step | script | what |
|---|---|---|
| 3 | `30-provision-container.sh new <pubkey> <iid1> [NAME]` | New container from the sealed seed + new identity sled volume, labels, devices. |
| 3 | `30-provision-container.sh complete <NAME>` | Verify an existing sled, set labels and add missing devices. Not for [legacy device migration](#stopped-guest-migration-operator-only). |
| 3b | `35-refresh-binaries.sh <NAME>` | Refresh `3tched-fs`, `op-grpc-bridge` and `zcall` from a pinned, receipted release on a stopped root. Checks guest libc and keeps `.pre-<stamp>` backups. Does not install units or change devices. |
| 3c | `sv/threetched-gateway` | **Host, before any bridge**: zero claw (`threetched`) in gateway mode on root-exclusive `127.0.0.1:844`. Pairing is off; do not issue a gateway token. |
| 4 | `START=1 …` / `incus start <NAME>` | Start only through the authorized owner. Guest mounts bind with `CallerV1.BindCurrentContainer` before serving the browser carrier. |
| 5 | `40-verify.sh [NAME]` | Read-only: seeds ro state, sled→container count (must be 1), devices, in-container service status, threetched gateway health. A leftover runtime-token file is reported and removed by the release. |

`SEED_NAME` in legacy identity tools is an operator setting. It does not
select the new distribution or runtime for an end user.

"Registering with Incus": the seed is not an Incus *image*; it is a read-only subvolume
in Incus volume layout (`metadata.yaml` + `rootfs/`) under `images/` on the pool.
Containers are `incus create --empty` placeholders swapped for a writable CoW snapshot of
the seed (`op-container from-seed` for `@seed`, `crates/op-container/src/seed.rs:56`;
the same swap by hand for other seeds, in step 3).

## Shared plugins bus

`op-session-bus` supervises the host `dbus-daemon`. `30-provision-container.sh` maps
host `/run/opdbus/bus` read-only to `/run/mounts/opdbus/bus` in the guest.
The `/run/opdbus` link makes the socket available as `/run/opdbus/bus/plugins.sock`.
The `3tched-bus` profile instead targets `/run/opdbus/bus` directly. Use one
layout, not both, and bind the directory rather than the replaceable socket.

The standalone guest services use `--bus` without `--session`. The bridge
resolves `CallerV1.BindCurrentContainer` from the D-Bus sender’s process
and committed container binding. Inspect each existing mount separately;
[guest calls](../../docs/FUSEFS.md#guest-calls) can span different binding modes.

The Golden activation startup allowance defaults to 90 seconds; the bridge's
observed cold start takes about 45 seconds. `GOLDEN_RESTART_WAIT` overrides it.

### Stopped-guest migration (operator only)

Use this procedure instead of ordinary `complete` and step 4 for a local
Incus **systemd or runit** guest with the exact legacy device layout. It does
not cover profiles, mixed or duplicate mounts, retained roots or LXD.
Run the guest helpers as root from `deploy/provisioning/`. Keep all plan
output, approvals and receipts private.

This is **transport maintenance only**. A dedicated, enabled `guest-ui`
must already serve `127.0.0.1:8443` with its own configured TLS files and
installed browser assets. A control-plane door on `8090` is not that
listener. Do not configure a new listener, change ports or repurpose the
chatbot door to make a plan pass. If any affected guest lacks this layout,
obtain separate role-specific approval and a compatible procedure **before**
publishing. The guest must have no competing fstab or mount-unit declarations.
For a native projected first view, retain `opdbus-views` and the existing
guest UI override; only `threetchedfs.service` needs a guest mount update.
For runit, both existing mount services must use the shared `guest-fuse-view`
helper. The separate control tunnel and UI runners are not replaced.

1. **Authorize before stopping.** Verify each affected session, its owner,
   sled and sole native attachment against the committed binding. Obtain
   each owner’s approval for the stop and migration. Reserve an exclusive
   maintenance window: no concurrent lifecycle, device or root changes.
   Stop the guests through the authorized lifecycle owner. Keep `START` unset.
   If host runit supervises a guest, verify the unit actually owns that guest.
   Only with the owner’s approval and under host rules, use
   `sudo sv down incus-ct-<name>` on that unit so it cannot automatically
   restart the guest during maintenance.
2. **Plan each guest before publishing.** Export `GUEST_NATIVE_UUID` and
   `GUEST_ROOT_UUID` from that guest’s approved records (Incus instance and
   writable `3tched-pool` root subvolume, respectively). Run
   `30-provision-container.sh complete --plugins-bus SESSION` without a digest.
   This only plans the change. Verify the resolved `NAME`, pins and proposed
   device replacement; obtain approval for the exact plan SHA-256. Do not
   derive approval from the guest name or reuse pins across guests.
3. **Publish the host release once.** With all affected guests stopped and
   plans approved, retain the previous release and publish the approved
   build with `./dev-release.sh --apply` from the repository root. Require
   successful publication and a ready shared plugins bus. Pin `GUEST_RELEASE`
   to the immutable, receipted release directory, not the moving `current` link.
4. **Refresh each stopped root.** With the same guest pins, run
   `35-refresh-binaries.sh NAME`, then `37-browser-receiver.sh NAME`.
   The latter updates only the managed FUSE transport, preserving both
   mount paths (including an existing `/run/mounts/threetchedFS`), listener,
   TLS and UI settings. Retain the file backups. After start, require exactly
   one guest-owned secondary view, not both spellings of its path.
5. **Apply once.** Run `30-provision-container.sh complete --plugins-bus SESSION SHA256`
   with that guest’s approved digest. Require Incus conditional update support,
   successful operation completion and exact stopped-state readback. Only
   then may the authorized lifecycle owner start the guest separately.

On any mismatch, failed phase, prior intent or uncertain outcome, **leave
the guest stopped**. Inspect the private `before.json`, `operation` and
`complete` records as available under `/var/lib/opdbus-release/guest-bus-<digest>/`.
Do not retry blindly, bypass the conditional update or start on partial
state. Rollback requires reconciling the native device state and restoring
the matching previous host release and guest backups before restart.

## Common systemd guest runtime

D-Bus and tmpfiles precede both `--bus` FUSE mounts. The browser bridge
runs `guest-ui` after the mounts, loopback and per-guest TLS initialization.
The control-only tunnel is not enabled for ordinary user images. NextDNS
uses the verified identity at startup; the host BPF fallback is separate.
Existing runit guests retain their managed lifecycle and host runit is
unchanged. No runit guest service tree is distributed.

### Devices per container (step 3)

| device | source (host) | path (container) |
|---|---|---|
| `fuse` | `/dev/fuse` | `/dev/fuse` |
| `runtime-run` | `tmpfs:` (Incus tmpfs; exactly `{type:disk, source:tmpfs:, path:/run}`, no `initial.mode`: the sealed typed device contract cannot carry it and adoption refuses it, `incus.rs:142,1612`) | `/run` |
| `opdbus-run` | `/run/opdbus/ct/<name>` | `/run/mounts/opdbus` (shift) |
| `plugins-bus` | `/run/opdbus/bus` | `/run/mounts/opdbus/bus` (read-only directory) |
| `catalog` | `/var/lib/opdbus/plugin-blobs` (sealed catalog) | same path (ro, shift) |
| `decoy-trust` | `/etc/op-dbus/decoy-trust.json` | same path (ro, shift) |
| `sled` | pool volume `identity-<session>` | `/agent/user` (ro) |
| `tunnel` | `/run/opdbus/tunnel` | `/run/mounts/opdbus/tunnel` (chatbot key only) |
| `tunnel-browser` | `/run/opdbus/tunnel-browser` | `/run/mounts/opdbus/tunnel-browser` (read-only, users only) |

Mount layering: no mount covers another. Each parent is mounted before anything under it:
`runtime-run` (`/run`) precedes `opdbus-run`, which precedes `plugins-bus` and its sibling tunnel mounts.
The catalog is not under `/dev/shm`: the guest init mounts its own tmpfs there. The earlier
`shm` disk was a workaround for that placement and the bridge refuses it on human containers;
it is not added to new containers. The running chatbot still has it until it is rewired. S96
recreates the `/run/opdbus/ct` host dirs at boot; it still creates the old `shm` dirs, which new containers do not use.

### Container UI door

The guest UI (`crates/op-grpc-bridge/src/container_ui_door.rs`) serves assets,
`ListPlugins`, `GetSchema`, `CallMethod` and `Subscribe` through the guest’s
own mount. The local listener and the carrier use the same TLS service.

### Browser delivery and existing guests

The guest UI calls `MountedNamespace::accept_browser_tls` on the sealed
`browser_carrier.browser_tls` stream and terminates TLS locally. Admission requires
a matching pinned stream declaration, a live identity binding and the exact
`cap.network.browser-carrier.open@v1` grant. A missing or denied carrier is
not permission to forward traffic to another identity.

For an existing Incus guest, retain its own sled and both mounted views.
Use the guest’s own TLS configuration. Do not add a per-identity browser port,
a socket-push receiver or a second bus.

For new LXD subsidiaries set `OP_UI_LISTEN` to the subsidiary's own TLS UI
when provisioning; the four-device request includes only the read-only browser
socket in addition to the original three devices. For an existing three-device
kiroween, do **not** add an LXD device: its durable admission pins the original
request. Stop the guest, install the revised `subsidiary-kiroween-3tchedfs`
service and restart it so the read-only directory is bound in a **fresh** `/run`
before the guest starts. Never mount through paths in a previously exposed run
tree. Use the helper above with its own `/var/lib/lxd/storage-pools/lxd-pool/custom/default_identity-<sid>`
and actual guest TLS listener. Install the same verified waiter and launcher
and enable its systemd unit. A missing guest UI is a deployment prerequisite,
not grounds to forward to an egress proxy or borrow another guest's TLS key.

Config: `user.opdbus.session_id`, `user.opdbus.wireguard_public_key`, `security.idmap.isolated=true`,
unprivileged, no nesting, `boot.autostart=false`, `raw.lxc`: `lxc.uts.name = <session>` (**hostname**),
`lxc.mount.auto = cgroup2:force`. No hostname is embedded in the payload.

### Identity sled (`identity-<session>`, mounted ro at `/agent/user`)

`session_id`, `issued_identity.iid1` (decoy-minted, delivered over WARP), `sealed_id`
(SID1 installed by `op-identity-accept`), `ledger/` (written by the host bridge),
`memory/cozo` (personal memory + soul; opened only by the host bridge, never by the container),
`wireguard_pubkey` (public key; written by step 3 `new`). Nothing is minted on antix1:
a new container needs its IID1 from the decoy (`op-decoy-issuer`, which seals the NextDNS
profile and device in; device defaults to the session id).

### NextDNS

* Install: official release tarball `nextdns_<ver>_linux_amd64.tar.gz` from
  github.com/nextdns/nextdns, SHA-256 pinned in `lib.sh` (1.50.2). Equivalent official
  apt route: `https://repo.nextdns.io/deb stable main` with key `https://repo.nextdns.io/nextdns.gpg`.
* At start, `nextdns.service` invokes `nextdns-run` to read the sled: `op-identity-accept --issued /agent/user/issued_identity.iid1
  --pubkey <key> --trust-store /etc/op-dbus/decoy-trust.json --out /agent/user/sealed_id`
  verifies the IID1 and prints `session_id profile_id device_name`
  (`crates/op-identity/src/bin/op-identity-accept.rs:13,77-82`; same source the old
  `3tched-seed-launch` used). With `--out` = the existing identical `sealed_id` nothing is written.
  The key comes from `/agent/user/wireguard_pubkey`.
* Runs `nextdns run -listen 127.0.0.1:53 -report-client-info -profile <id> -forwarder https://dns.nextdns.io/<id>/<device>`.
  nextdns has **no device-name flag**; the device name rides on the DoH path (as the old
  `nextdns.conf.template` did). The ID is never hardcoded or echoed by the run script.
* ⚠ Flag: the container has no NIC. Every container gets egress via
  `ct-egress-bpf` (BPF-transparent TCP, host direct dial, DNS stub
  `127.0.0.2`), so upstream DoH uses that path. Seed `/etc/resolv.conf`
  lists `127.0.0.1` (this client) then `127.0.0.2` (the BPF stub).
  nextdns' own log lines may include the profile in its DoH URL; `/var/log/nextdns` stays in the container.

### Gateway token

The bridge reads `THREETCHED_RUNTIME_ENDPOINT` (fixed to `http://127.0.0.1:844`) and
`THREETCHED_RUNTIME_AGENT` (default `dashboard`). It does not read or send a gateway
pairing token. `[gateway] require_pairing` is false. `pair-threetched-gateway.sh` does
not issue a token. The release removes any leftover file under `/etc/op-dbus/secrets/`.

## Zero claw gateway + pairing

Zero claw = `/usr/local/libexec/op-dbus/threetched/threetched` (`zeroclaw 0.8.4`; binary side
spelled `threetched`, nothing renamed). It runs **only as a gateway**: all backend model
traffic goes through it, so no `agent`/standalone mode. Config/data dir `/var/lib/zeroclaw`
(`/var/lib/threetched` is a symlink to it): `config.toml` `[gateway] host=127.0.0.1 port=844
require_pairing=false allow_public_bind=false`. A leftover `paired_tokens` entry in
`/var/lib/zeroclaw` is unused once that config is what the gateway runs.

**Gateway command** (`sv/threetched-gateway/run`):

    threetched gateway start --config-dir /var/lib/zeroclaw --host 127.0.0.1 --port 844 --log-level warn

run as root under `env -i` (HOME=/var/lib/zeroclaw/home, ZEROCLAW_CONFIG_DIR=/var/lib/zeroclaw).
Sources: `threetched gateway start --help`; ZeroClaw `src/main.rs:4013-4021` (`start` →
`run_gateway_if_enabled`; unlike `gateway restart`, `main.rs:3848-3864`, it does not shut down
another gateway). Readiness `check`: `GET /health` (`crates/zeroclaw-gateway/src/lib.rs:1640`).
The run script refuses to start if something already listens on 844 or if the kernel's
`ip_unprivileged_port_start` no longer protects that port.

**Pairing is off.** Do not run a pair flow and do not write a gateway token.
`sv/threetched-pair` only keeps `/run/threetched-paired` so an older image that
waits on the flag can start. Ordering is `threetched-gateway` up (`sv check` =
`/health`), then `op-grpc-bridge`.

**Install (not done; templates only):** copy `sv/threetched-gateway` to `/etc/sv/`,
then link it into the runsvdir. Do not install a pairing step.

**Uncertain / check before enabling:**
* The repo's own service runs the same explicit `threetched gateway start` command on port 844
  and patches provider keys into the config at every start. Run **one** service, not both. The
  gateway template relies on provider settings already persisted in `config.toml`.
* ZeroClaw source read is the golden-run checkout (`/var/tmp/golden-run-20261118-native-recovery.0NqTu0/source`);
  its CLI help matches the installed binary, but its exact commit vs the binary was not proven.
* The gateway is loopback on the host. A bridge **inside** a NIC-less container cannot reach host
  `127.0.0.1:844`; container use needs the host gateway in the image (BPF egress reaches public endpoints only, never host loopback).
* Never unseal a retained seed to refresh a launcher. Prepare a new writable
  candidate and keep the previous read-only snapshot for rollback.

### gRPC libraries

Both are **required**:

1. **Tonic** (hyperium/tonic; workspace currently `tonic 0.12` + `prost`, `tonic-web`,
   `tonic-health`, `tonic-reflection`) — what the current `op-grpc-bridge` binary is built on.
2. **The official gRPC Rust implementation**, crate `grpc` **0.9.0**, repo
   https://github.com/grpc/grpc-rust (crates.io lists that repo for `grpc` 0.9.0).

The runtime ships prebuilt guest programs. Verify the base's libc and
dynamic-library compatibility before composition; do not build in a guest
or replace individual binaries in a pinned payload.

## Checklist from the failed `3xcontrolchatbot-seedtest` (read-only inspection, 2026-11-18)

Ubuntu seed, systemd. Its syslog: `3tched-fs: Error: open bounded source
/dev/shm/opdbus/plugin-blobs/.manifest.json: No such file or directory` (704×), both
`3tchedfs`/`threetchedfs` failed, so `op-grpc-bridge.service` failed with `result 'dependency'`.
Its config has only `fuse`, `opdbus-run`, `root`. Missing, all now covered by step 3:
`catalog` device (the direct cause), `lungs` device, identity `sled`, `decoy-trust`,
`user.opdbus.session_id`/`wireguard_public_key`, `security.idmap.isolated`, `lxc.uts.name`;
plus the in-image threetched duplicate-path fix (step 2 copies the fixed `3tched-fs`).

## Rollback

* Runtime or distro: select the prior approved pair for a fresh private
  derivative. Never unseal a retained base, guest or received payload.
* Labels/devices: `incus config unset <n> user.opdbus.session_id user.opdbus.wireguard_public_key`,
  `incus config device remove <n> <dev>`; prior config saved in `runs/<n>.config.before-<stamp>.yaml`.
