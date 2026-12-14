# The antix1 host

antix1 is the host that runs 3tched and holds the repository at
`/srv/git/3tchedDbus`. Everything on this page was read read-only on
2026-12-14 unless it cites a source file. Services were not restarted or
probed for health.

The host uses **runit** and `sv`. s6 material in older documents is archival.
`README.md` calls the host antiX; `AGENTS.md`'s host-service policy calls it
Artix (see [unconfirmed](../unconfirmed.md)).

## Services in the repository

`deploy/runit/` holds 116 entries, including two lists:

- `enabled-services`: decoy-admin-reverse-ssh, opdbus-rundirs, opdbus-grants,
  op-session-bus, op-grpc-bridge, op-perspective-tls-projector,
  op-browser-route-adapter, op-web, op-compliance-static,
  op-compliance-wireguard, compliance-cozo, op-runit-systemctl, emqx,
  threetched, unified-execution, notebook-sources-sync, identity-roots,
  chatbot-identity, subsidiary-hackathon-3tchedfs, ovsdb-server,
  op-warp-endpoint, qdrant.
- `retired-services`: Netmaker and its relays, the old MCP services
  (`op-mcp-cognitive`, `op-cognitive-mcp`, `op-mcp-compact`,
  `op-mcp-agents`, `op-mcp-blob-schema`, `notebooklm-mcp`), `op-waypipe-grpc`,
  `op-chat`, `op-chat-responder`, `zeroclaw`, `3tched-fs`, `3tched-fs-native`,
  and others.

## Services linked on the host

Linked in `/etc/runit/runsvdir/default` (linked is not the same as healthy).
3tched-related entries:

| Area | Services |
| --- | --- |
| Door and control plane | op-grpc-bridge, op-web, op-runit-systemctl, opdbus-grants, opdbus-rundirs, opdbus-vip-door-8080, opdbus-vip-door-8090 |
| 3tchedFS | 3tched-fs, threetched-fs, subsidiary-kiroween-3tchedfs |
| Identity and TLS | op-perspective-tls-projector, perspective-cert-renew, op-browser-route-adapter, browser-ingress-bpf |
| Containers | incus, incus-ct-3tchedChatbot, incus-ct-Jeremy, lxd, lxcfs |
| Per-identity egress | ct-egress-bpf-3tchedChatbot, ct-egress-bpf-Jeremy, ct-egress-bpf-kiroween |
| Networking | openvswitch-switch, ovsdb-server, ovsbr0-host, ovsbr0-mesh-gw, ovsbr0-warp-port, op-warp-vip-ports, warp-svc, xray-egress-client, threetched-gateway |
| Storage and search | cozo-ublk-500g, cozo-ublk-lxd, qdrant, golden-mount |
| Compliance | compliance-cozo, op-compliance-static, op-compliance-wireguard |
| Monitoring | prometheus, grafana, node-exporter |
| Remote access | desktop-commander-remote, ssh, xrdp, wayvnc |

`3tched-fs` is linked on the host but listed in `retired-services`. This book
did not resolve which is intended.

`desktop-commander-remote` runs as user `jeremy`, with logs in
`/var/log/op-dbus/desktop-commander-remote` (set up 2026-12-13).

## Paths

| Path | What |
| --- | --- |
| `/srv/git/3tchedDbus` | The authoritative repository. |
| `/etc/op-dbus/secrets/` | One file per secret. The only place for secrets. |
| `/etc/op-dbus/env/` | One file per setting. |
| `/etc/op-dbus/tls/` | TLS material. |
| `/etc/op-dbus/` | Also `bridge.env`, `model-providers.toml` and the human lungs session files. |
| `/usr/local/libexec/op-dbus/bin/` | Installed binaries such as `opblob`. |
| `/usr/local/share/op-dbus/dashboard/` | The static UI that op-web serves. |
| `/opt/op-dbus/current` | The active release. See [Golden releases](golden.md). |
| `/run/mounts/` | 3tchedFS mounts. See [3tchedFS](../architecture/3tchedfs.md). |
| `/run/opdbus/` | Runtime sockets (lungs, tunnel). |
| `/dev/shm/opdbus/` | Sealed blobs, state, grants. |
| `/var/lib/opdbus/` | Containers, identity, plugin blobs, backups. |

## Secrets and settings

From `AGENTS.md`: secrets go only in `/etc/op-dbus/secrets/`, one file per
secret; settings go in `/etc/op-dbus/env/`. Never put either in `.bashrc`,
`.env` files or the repository. This book names those files and never their
contents.

## Changing the host

- Never hand-copy binaries onto the running host. Deploy with
  [`./activate-golden.sh`](golden.md).
- A build does not imply an install or a restart.
- Network flow writes go only through the sealed network plugins. See
  [Networking](../architecture/networking.md).
