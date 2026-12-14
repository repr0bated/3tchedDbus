# 3tchedFS

Sources: the Library page [FUSEFS.md](../library/docs/FUSEFS.md) (the full
protocol), `AGENTS.md` (MCP retirement), crate page
[_3tched-fs](../crates/_3tched-fs.md), runit `deploy/runit/3tched-fs/run`.

3tchedFS is the schema filesystem. It is the container's "lungs": an identity
reads and calls the sealed methods it is allowed to use through its own mounted
namespace, and every call is admitted and receipted by the bridge. It replaced
MCP (owner, 2026-10-28).

- Package `_3tched-fs` (Rust 2024), directory `crates/_3tched-fs`, binary
  `3tched-fs`.
- runit service `3tched-fs` runs it through the sealed loader:
  `/usr/local/libexec/op-dbus/bin/opblob 3tched-fs run`. A second service,
  `threetched-fs`, also exists under `deploy/runit/`.

## Where it is mounted

| Path | What |
| --- | --- |
| `/run/mounts/3tchedFS` | The host mount. |
| `/run/mounts/threetchedFS`, `/run/mounts/threetched` | threetched views. |
| `/run/mounts/by-container/<name>/3tchedFS` | A container's own namespace. |
| `/run/mounts/by-session/...` | Per-session views. |
| `/run/opdbus/lungs/lungs.sock` | The lungs socket: `LungsV1.Bind`, `LungsV1.BindCurrentContainer`, `PluginV1.CallWithOperationId`. |

## What a mount contains

At the root: `.3tchedfs.json`, `view.json`, `capabilities/`, `operations/`,
`plugins/`, `publications`, `relationships/`, `streams`.

Per plugin (`plugins/<plugin>/`): `capabilities.json`, `data`,
`object.blob.json`, `object.hash`, `operations`, `schema.json`, `streams`,
`value.json`.

Per operation (`plugins/<plugin>/operations/<method>/`): `input.schema.json`,
`output.schema.json`, `metadata.json`, `call`.

## Calling a method

```text
open  operations/<plugin>/<method>/call   read-write
write one JSON request (at most 1 MiB)
fsync                                    -> dispatch through Runtime::call
seek 0
read                                     -> the receipt
```

Do not retry on `EIO` or an `outcome_unknown` result: the call may have run.
`FUSEFS.md` has the full errno table.

## Budgets

From `FUSEFS.md`: 256 open handles, 64 MiB, 16 MiB per document, 1 MiB per
call, 4 concurrent jobs, 32 waiters.

## Identity modes

`host_session`, `guest_kernel`, `credential`, `container_bound`, `unbound`.
The mode decides which identity a call runs as. See [Identity](identity.md).

## Live plugin list

Observed read-only on 2026-12-14, `/run/mounts/3tchedFS/plugins` on antix1
listed: adc, agent_config, ai_sdk, antigravity, antigravity_chat,
browser_carrier, btrfs, chat_response, chat_sdk, cognitive, config, cozo, cron,
ctl_plane_chatbot, datastore, dnsresolver, elevation, embedding_model, emqx,
endpoint, execution_delegation, fail2ban, freedesktop, full_system, fuse,
gcloud_adc, gemma_brain, ghostbridge, grafana, hardware, human_principal,
identity_sled, incus, jev, json_render, keypair, keyring, large_language_model,
login1, lxd, mail_server, memory, model_registry, net, notebooklm, oci,
openflow, openflow_obfuscation, oscal_subid_registry, ovsdb_bridge,
packagekit, pcidecl, persona, privacy_routes, procfs, project, prometheus,
proxy_server, qdrant, routing_decision, rovs_commands, rtnetlink,
schema_renderer, schema_tag_registry, service, sess_decl, shared_unix_socket,
snowball, software, tunnel, unix_socket, users, web_ui, wg_opdbus, wgcf,
workflows, xray.

A plugin listed on the mount is published. That does not show that each of its
methods works.
