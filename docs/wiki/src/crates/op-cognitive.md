# op-cognitive

> (no description in Cargo.toml)

| | |
|---|---|
| Path | `crates/op-cognitive` |
| Package | `op-cognitive` |
| Workspace member | yes |
| Source lines | 12242 |
| Entry | `crates/op-cognitive/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Embedded cognitive runtime for `op-grpc-bridge`.

A native library for cognitive memory and dynamic content loading. The
bridge supplies caller authorization; this library opens no public transport.
Provides tools for:
- Memory storage and retrieval
- Dynamic content loading
- Cognitive state management
- Context-aware tool discovery (code_search, code_context, code_index)
- Typed namespace tools for Operation D-Bus
- Conversation session management
- Quota awareness

## Binaries

- `op-chain-vector-ingest`
- `op-chain-vectors`
- `op-cog-admin`

## Top-level modules (26)

`activity_filter`, `agent_tools`, `blob_catalog_tool`, `blob_vectors_tool`, `chain_vectors`, `code_tools`, `cognitive_tools`, `context_awareness`, `cozo_shuttle`, `dbus_interface`, `doctor`, `gemini_fallback`, `generator_retrieval`, `grpc_service`, `interceptor`, `memory_store`, `qdrant_shuttle`, `quota`, `rag_pipeline`, `semantic_search`, `server`, `session`, `soul_memory`, `tool_profiles`, `typed_tools`, `voyage`

## Path dependencies

- [op-agents](op-agents.md)
- [op-identity](op-identity.md)
- [op-mcp](op-mcp.md)
- [op-plugins](op-plugins.md)
- [op-snowball](op-snowball.md)
- [op-state-store](op-state-store.md)

## Used by

- [op-assistant-grpc](op-assistant-grpc.md)
- [op-chat](op-chat.md)
- [op-grpc-bridge](op-grpc-bridge.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_cognitive` rustdoc](../api/op_cognitive/index.html).
The link works only after that build; `cargo doc` is not run by default.

