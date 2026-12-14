# Architecture overview

This page shows how the pieces fit. Each box has its own page.

```text
 browser / agent / FUSE caller
            |
            v
   decoy (Oracle) ── WireGuard termination, issues OIA1 / IID1
            |         [identity: container == WireGuard key]
            v
   OpenFlow on ovsbr0 ──> the identity's container
            |
            v
   TLS door :8090  (op-grpc-bridge, interceptor anchors session, writes SID1)
            |
            v
   Runtime::call ──> execution tracker (Running) ──> JEV admit/refuse
            |
            v
   Runtime::call_owned ── backend dispatch only here:
            |   D-Bus plugin objects /org/opdbus/v1/plugins/<name>
            |   3tchedFS call files, providers/LLMs, tunnel effects
            v
   ReceiptCompleted  +  sled ledger append   (one action)
            |
            v
   MutationEngine folds results into SHM state ──> streams / UI
```

## The parts

| Part | Page | Main crates |
| --- | --- | --- |
| Single ingress, admission, receipts | [Door and runtime](door-and-runtime.md) | `op-grpc-bridge`, `op-execution-tracker` |
| One schema per plugin, sealed blobs | [Schema and sealed blobs](schema-and-blobs.md) | `op-plugins`, `op-blob` |
| Identity, SID1, OIA1, genesis | [Identity](identity.md) | `op-identity`, `op-grpc-bridge` |
| Host TLS identity and UI domain | [Perspective](perspective.md) | `op-network`, runit projector |
| The schema filesystem | [3tchedFS](3tchedfs.md) | `_3tched-fs` |
| Memory, recall, specialists | [Cognitive functions](cognitive.md) | `op-cognitive` |
| Receipts and hash chain | [Audit chain](audit-chain.md) | `op-execution-tracker`, `op-snowball`, `op-state-store` |
| OSCAL sub-ids, compliance corpus | [Compliance](compliance.md) | `op-compliance`, `op-oscal-subid` |
| GhostBridge, OVS, WireGuard | [Networking](networking.md) | `op-network`, `op-tunnel-mux` |
| Cozo, ublk, btrfs, containers | [Storage](storage.md) | `op-cozo-store`, `cozo-ublk`, `op-container` |
| Chat route, AI SDK stream, JEV | [Chat and UI](chat-and-ui.md) | `op-chat-interface`, `op-chat-responder`, `ai-sdk` |
| What MCP was and what remains | [MCP (retired)](mcp.md) | `op-mcp-door` |

## Invariants

These are the load-bearing rules from `AGENTS.md`, "Architecture". Breaking
one is a design change, not a bug fix.

1. **D-Bus is the only control plane.** No subprocesses, direct file reads of
   live state, or polling loops in plugin code. New capabilities register as
   plugins in `crates/op-plugins/src/default_registry.rs`, never as new gRPC
   proto packages.
2. **The plugin is the schema.** One source of truth, sealed into the blob.
   No parallel `schemas/` directory.
3. **The sealed blob is the plugin.** A plugin exists if and only if its blob
   is in the catalog under `/dev/shm/opdbus/plugin-blobs/`.
4. **MutationEngine owns state.** It commits the full state tree to SHM before
   notifications; streams read committed SHM.
5. **The door is the sole ingress; the tracker is the sole gate before
   egress** (owner, 2026-11-22).
6. **MCP is retired** (owner, 2026-10-28), with one per-identity exception for
   ZeroClaw's chat agents (owner, 2026-12-06). See [MCP](mcp.md).
7. **No SQLite.** Use CozoDB (`op-cozo-store`).
8. **Snowball is a session ledger**, not a snapshot set (owner, 2026-11-02).
