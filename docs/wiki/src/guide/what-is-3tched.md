# What 3tched is

3tched is a Linux control plane written in Rust. Its central ideas, as the
repository states them in `AGENTS.md`, `docs/FUSEFS.md` and the crate docs:

- **The container is the identity.** Each identity is a container, and the
  container's WireGuard public key is the identity. Connections are routed to
  the container that holds the identity; the browser is never authenticated a
  second time. See [Identity](../architecture/identity.md).
- **D-Bus is the only control plane.** Every capability is a plugin: a D-Bus
  object at `/org/opdbus/v1/plugins/<name>` under `org.opdbus.v1`.
- **The plugin is the schema.** Each plugin has one schema, sealed into a
  binary blob. D-Bus signatures, 3tchedFS files, gRPC shapes and UI fields all
  derive from it. See [Schema and sealed blobs](../architecture/schema-and-blobs.md).
- **One door.** All calls enter through the TLS door on `:8090`
  (`op-grpc-bridge`), pass `Runtime::call`, are admitted by the execution
  tracker and JEV, and complete only with a receipt. See
  [The door and the runtime](../architecture/door-and-runtime.md).
- **3tchedFS instead of MCP.** An identity reads and calls its sealed methods
  through its own mounted filesystem (`operations/<plugin>/<method>/call`).
  The owner retired MCP on 2026-10-28. See [3tchedFS](../architecture/3tchedfs.md)
  and [MCP (retired)](../architecture/mcp.md).
- **Every action leaves a receipt.** Receipts and a hash-chained ledger record
  what happened. See [Audit chain](../architecture/audit-chain.md).
- **Compliance as data.** OSCAL-style sub-identifiers name every operation, and
  a compliance corpus is kept in Cozo and Qdrant. See
  [Compliance](../architecture/compliance.md).

## Names you will meet

| Name | Meaning |
| --- | --- |
| 3tched | The product and company (3tched LLC). |
| Malkovich | The control-plane identity, its container and the authoritative repository (owner, 2026-12-13). |
| op-dbus | The historical project and crate prefix (`op-*`). |
| odbus-verified | The previous repository, replaced by Malkovich. |
| 3tchedFS | The schema filesystem (FUSE), package `_3tched-fs`, binary `3tched-fs`. |
| GhostBridge | The networking and identity-routing design (decoy, OpenFlow, WireGuard). |
| JEV | The in-process judge that admits or refuses a call. |
| Perspective | The host's wildcard TLS identity and UI domain; see [Perspective](../architecture/perspective.md). |
| threetched | The autonomous ZeroClaw-derived executable `/usr/bin/threetched`, reached only through its sealed plugin. |

The [Glossary](../glossary.md) has more.
