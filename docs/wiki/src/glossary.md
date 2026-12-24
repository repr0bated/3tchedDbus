# Glossary

| Term | Meaning | See |
| --- | --- | --- |
| 3tched | The product and company (3tched LLC). | [What 3tched is](guide/what-is-3tched.md) |
| 3tchedFS | The schema filesystem (FUSE), package `_3tched-fs`, binary `3tched-fs`. | [3tchedFS](architecture/3tchedfs.md) |
| `activate-golden.sh` | The one command that deploys a new version. | [Golden](operations/golden.md) |
| ai-sdk | Rust port of the Vercel AI SDK v7 UI message stream. | [Chat and UI](architecture/chat-and-ui.md) |
| call file | `operations/<plugin>/<method>/call`: write JSON, fsync, read the receipt. | [3tchedFS](architecture/3tchedfs.md) |
| Chat_Route | The headless chat turn processor in `op-chat-interface`. | [Chat and UI](architecture/chat-and-ui.md) |
| cognitive | The plugin for memory, recall, code search and specialists (`op-cognitive`). | [Cognitive](architecture/cognitive.md) |
| CozoDB | The embedded database. SQLite is not used for new work. | [Storage](architecture/storage.md) |
| decoy (Oracle) | The sole WireGuard termination; issues OIA1 and IID1. | [Identity](architecture/identity.md) |
| door | The TLS ingress on `:8090` in `op-grpc-bridge`; the only way in. | [Door and runtime](architecture/door-and-runtime.md) |
| execution tracker | The sole gate before egress; commits `Running` and `ReceiptCompleted`. | [Door and runtime](architecture/door-and-runtime.md) |
| GhostBridge | The identity-routing network design: decoy, OVS/OpenFlow, WireGuard. | [Networking](architecture/networking.md) |
| golden | A release built as a read-only btrfs OS snapshot with two slots. | [Golden](operations/golden.md) |
| identity sled | Per-identity durable store; pool volume `identity-<session>`. | [Identity](architecture/identity.md) |
| IID1 | A decoy-issued identity. | [Identity](architecture/identity.md) |
| JEV | The in-process judge that admits or refuses each call. | [Chat and UI](architecture/chat-and-ui.md) |
| Malkovich | The control-plane identity, its container and the authoritative repository, at `/srv/git/3tchedDbus`. | [Repository](guide/repository.md) |
| plugins bus | `op-session-bus` runs the shared D-Bus at `unix:path=/run/opdbus/bus/plugins.sock`. The bridge owns `org.opdbus.v1.plugins`. | [3tchedFS](architecture/3tchedfs.md) |
| MutationEngine | Owns state; commits to SHM before notifying. | [Overview](architecture/overview.md) |
| OIA1 | The decoy's Ed25519-signed oracle assertion. | [Identity](architecture/identity.md) |
| op-dbus | The historical project name and crate prefix. | [What 3tched is](guide/what-is-3tched.md) |
| OPBLOB01 | The magic of a sealed plugin blob. | [Schema and blobs](architecture/schema-and-blobs.md) |
| opblob | The binary that seals and persists the plugin catalog. | [Building](guide/building.md) |
| perspective key | The owner's name for the container's signing key, bound to its WireGuard key. Not "voice key". | [Perspective](architecture/perspective.md) |
| Perspective TLS | The host's wildcard TLS identity; UI domain `perspective.3tched.com`. | [Perspective](architecture/perspective.md) |
| PluginSchema | The single schema of a plugin, sealed into its blob. | [Schema and blobs](architecture/schema-and-blobs.md) |
| receipt | The proof a call completed, written with the ledger append. | [Audit chain](architecture/audit-chain.md) |
| SID1 / SealedId | The sealed session identity, `sid1:<base64url>`. Replaced OIB1. | [Identity](architecture/identity.md) |
| snowball | The session ledger. Not a snapshot set. | [Audit chain](architecture/audit-chain.md) |
| subid | `<category>.<component-type>.<subject>.<verb>[.<facet>][@vN]`. | [Schema and blobs](architecture/schema-and-blobs.md#sub-identifiers) |
| threetched | The ZeroClaw-derived executable `/usr/bin/threetched`, reached through its sealed plugin. | [Chat and UI](architecture/chat-and-ui.md) |
| Voyage | Embedding models (Voyage-4 family, 1024 dimensions). | [Cognitive](architecture/cognitive.md) |
