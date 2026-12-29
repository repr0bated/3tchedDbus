# op-cognitive

> (no description in Cargo.toml)

| | |
|---|---|
| Path | `crates/op-cognitive` |
| Package | `op-cognitive` |
| Workspace member | yes |
| Source lines | 12240 |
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

## Top-level modules (27)

`activity_filter`, `agent_tools`, `blob_catalog_tool`, `blob_vectors_tool`, `chain_vectors`, `code_tools`, `cognitive_tools`, `context_awareness`, `corpus_search`, `cozo_shuttle`, `dbus_interface`, `doctor`, `gemini_fallback`, `generator_retrieval`, `grpc_service`, `interceptor`, `memory_store`, `qdrant_shuttle`, `quota`, `rag_pipeline`, `semantic_search`, `server`, `session`, `soul_memory`, `tool_profiles`, `typed_tools`, `voyage`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-cognitive/src/activity_filter.rs`: Chatbot Activity Filter — Schema-Derived Public: enum `Significance`, fn `derive_significance`, enum `OpKind`, struct `ActivityEvent`, enum `FilterDecision`, enum `SuppressReason`, fn `is_pii`, struct `FilterTunables`, struct `ActivityFilter`.
- `crates/op-cognitive/src/agent_tools.rs`: MCP tool registry adapter for built-in agents. Public: fn `register_agent_tools`.
- `crates/op-cognitive/src/bin/op-chain-vector-ingest.rs`: Receive hook for vector-dump replication: index received vectors and chain links.
- `crates/op-cognitive/src/bin/op-chain-vectors.rs`: Operator CLI for the snowball vector pipeline (`snowball_footprints` only).
- `crates/op-cognitive/src/bin/op-cog-admin.rs`: Minimal admin CLI for the op-cognitive cozo store.
- `crates/op-cognitive/src/blob_catalog_tool.rs`: MCP tool exposing the full sealed-blob plugin catalog as one payload. Public: fn `register_blob_catalog_tool`.
- `crates/op-cognitive/src/blob_vectors_tool.rs`: MCP tools for the blob-vector Qdrant collection. Public: fn `register_blob_vectors_tools`.
- `crates/op-cognitive/src/chain_vectors.rs`: Snowball vector projection: chain block -> Voyage embedding -> chain Public: trait `ProjectionPolicy`, struct `FlattenAll`, fn `embedding_text_under`, struct `HostLoad`, struct `VectorMeta`, struct `ChainVectorIndex`, fn `search_session_events`, struct `LedgerPoint`, fn `upsert_session_ledger`, struct `ProjectionSummary`, fn `project_writes_qdrant`, struct `IngestSummary`, and 1 more.
- `crates/op-cognitive/src/code_tools.rs`: Code-Context MCP Tools Public: fn `register_code_tools`, struct `CodeSearchTool`, struct `CodeContextTool`, struct `CodeIndexTool`.
- `crates/op-cognitive/src/cognitive_tools.rs`: Cognitive Tools for MCP Public: struct `CognitiveToolRegistry`, struct `GeminiQueryTool`, struct `MemoryTool`.
- `crates/op-cognitive/src/context_awareness.rs`: Session activity informs suggestions; it never grants a right to search. Public: enum `PushTrigger`, struct `KnowledgePush`, enum `KnowledgeContent`, struct `SessionActivity`, enum `ActivityType`, struct `ContextAwarenessConfig`, struct `ContextAwarenessEngine`.
- `crates/op-cognitive/src/corpus_search.rs`: Search over the corpora the compliance pipeline fills. Public: MAX_HITS `u64`, enum `Corpus`, struct `CorpusLink`, struct `CorpusEvidence`, struct `CorpusHit`, struct `CorpusSearch`.
- `crates/op-cognitive/src/cozo_shuttle.rs`: Re-exports the shared CozoDB shuttle from the `op-cozo-store` crate.
- `crates/op-cognitive/src/dbus_interface.rs`: D-Bus interface for the Cognitive tool registry. Public: struct `CognitiveInterface`.
- `crates/op-cognitive/src/doctor.rs`: 🛷 Doctor Diagnostics — R15 Public: struct `DiagnosticReport`, struct `ComponentStatus`, fn `run_diagnostics`, fn `get_query_history`.
- `crates/op-cognitive/src/gemini_fallback.rs`: 🔴 Gemini Fallback — R12 Public: struct `GeminiConfig`, struct `GeminiCitation`, struct `GeminiQueryResult`, struct `DeepResearchResult`, struct `ResearchSection`, struct `GeminiFallback`.
- `crates/op-cognitive/src/generator_retrieval.rs`: Canvas references are data, not routes. The offline indexer and this reader Public: GENERATOR_REFERENCE_COLLECTION `&str`, GENERATOR_EMBEDDING_MODEL `&str`, GENERATOR_EMBEDDING_DIMS `u32`, struct `GeneratorChunk`, struct `GeneratorHit`, struct `ReferenceCorpus`, struct `GenerationRetrieval`, fn `retrieve_generator_context`, fn `corpus_manifest`.
- `crates/op-cognitive/src/grpc_service.rs`: CognitiveToolService compatibility implementation. Public: struct `CognitiveGrpcService`.
- `crates/op-cognitive/src/interceptor.rs`: Public: struct `GhostbridgeIdentity`, fn `ghostbridge_interceptor`.
- `crates/op-cognitive/src/lib.rs`: Embedded cognitive runtime for `op-grpc-bridge`. Public: mod `activity_filter`, mod `agent_tools`, mod `blob_catalog_tool`, mod `blob_vectors_tool`, mod `chain_vectors`, mod `code_tools`, mod `cognitive_tools`, mod `context_awareness`, mod `corpus_search`, mod `cozo_shuttle`, mod `dbus_interface`, mod `doctor`, and 16 more.
- `crates/op-cognitive/src/memory_store.rs`: Cognitive Memory Store Public: enum `NamespaceKind`, struct `MemoryNamespace`, struct `MemoryEntry`, struct `EntryQuery`, struct `MemoryStats`, struct `CognitiveMemoryStore`.
- `crates/op-cognitive/src/qdrant_shuttle.rs`: Public: struct `SessionTraceContext`, struct `QdrantSemanticShuttle`, struct `RefreshBlobVectorsSummary`.
- `crates/op-cognitive/src/quota.rs`: Quota Awareness Layer (R11) Public: struct `QuotaTier`, struct `QuotaManager`.
- `crates/op-cognitive/src/rag_pipeline.rs`: RAG ingestion pipeline for source content (live workspace files). Public: DEFAULT_VOYAGE4_COLLECTIONS `&[&str]`, struct `FileMeta`, enum `FileType`, struct `Chunk`, struct `IngestStats`, struct `RagResult`, struct `CodeFilter`, enum `RetrievalMode`, struct `RetrievalProfile`, struct `RagPipeline`, fn `default_collection_from_env`, fn `default_collections_for_mode`, and 1 more.
- `crates/op-cognitive/src/semantic_search.rs`: Semantic search methods: search_code, search_compliance, index_file, list_collections. Public: struct `SemanticSearch`.
- `crates/op-cognitive/src/server.rs`: Bridge-owned cognitive runtime. Public: struct `CognitiveServer`.
- `crates/op-cognitive/src/session.rs`: Session Manager — Conversation Memory (R2, R10) Public: struct `ConversationSession`, struct `QueryTurn`, struct `SessionManager`.
- `crates/op-cognitive/src/soul_memory.rs`: Typed APIs for Soul Memory (persistent agent identity) and Public: struct `SoulMemory`, struct `AgentNamespaceBinding`, struct `SoulUpdate`, struct `SoulMemoryStore`.
- `crates/op-cognitive/src/tool_profiles.rs`: ⚖️ Tool Profiles — R14 Public: enum `ToolProfile`, fn `tools_for_profile`, fn `is_tool_allowed`, struct `ProfileTokenEstimate`, fn `token_estimate`, fn `current_profile`.
- `crates/op-cognitive/src/typed_tools.rs`: 🟢 Typed Tool Registry — NotebookLM Namespace Mapping (R16) Public: fn `register_typed_tools`.
- `crates/op-cognitive/src/voyage.rs`: Public: struct `VoyageClient`.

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

