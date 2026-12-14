# Cognitive functions

Sources: crate page [op-cognitive](../crates/op-cognitive.md);
`crates/op-grpc-bridge/src/runtime_cognitive.rs`; `AGENTS.md` (MCP retirement,
RAG pipeline, `COGNITIVE_*` settings); the Library pages
[cognitive client guide](../library/docs/COGNITIVE_CLIENT_GUIDE.md),
[context awareness](../library/docs/CONTEXT_AWARENESS.md),
[vectors](../library/docs/vectors.md) and
[semantic search setup](../library/docs/SEMANTIC_SEARCH_SETUP.md).

> **Status.** This page describes the design and what the source and the live
> mount publish. It does not show that memory or recall work correctly. The
> owner reported on 2026-12-13 that the memory functions do not work, and the
> port of all cognitive functions to 3tchedFS is tracked as its own task. See
> [What this book could not confirm](../unconfirmed.md).

## Where it runs

- Crate `op-cognitive` (formerly `op-cognitive-mcp`). It is embedded in
  `op-grpc-bridge` and opens no listener of its own
  (`CognitiveServer::new_durable`).
- The bridge wires it in `runtime_cognitive.rs`, so cognitive calls go through
  `Runtime::call` like any other call (see [Door and runtime](door-and-runtime.md)).
- Settings use `COGNITIVE_*`. `COGNITIVE_QDRANT_URL` defaults to
  `http://127.0.0.1:6334`. The older `COGNITIVE_MCP_QDRANT_URL` is obsolete.

## How it is reached

Over 3tchedFS, not MCP:

- plugin id `cognitive`
- call path `plugins/cognitive/operations/<method>/call`
- D-Bus object `/org/opdbus/v1/plugins/cognitive`

The in-process cognitive MCP and compact MCP are retired (owner, 2026-10-28).

## Storage

- **Cozo** is the persistent memory owner.
- **Qdrant** (gRPC `127.0.0.1:6334`) with **Voyage** embeddings is the
  semantic shuttle. Voyage-4 models share one 1024-dimension space;
  `_large` and `_lite` are quality tiers. Source indexing goes through
  `code_index` (mode `source`) into `repos_lsp_*_voyage_4_large` and
  `repos_lsp_*_voyage_4_lite`. The `repos_lsp_*_voyage_code_4` and
  `repomix_rag` collections are retired.
- Personal memory for an identity is in `identity-<session>/memory/cozo`
  (commit `97f68942`).
- Search moved to Cozo in commits `769c5d3c` and `344ea607`. A RocksDB-backed
  cognitive memory exists only as a deferred spec (`98904015`).

## Operations published on the host mount

Observed read-only on 2026-12-14 under
`/run/mounts/3tchedFS/plugins/cognitive/operations`:

| Group | Operations |
| --- | --- |
| Memory | `memory_store`, `memory_retrieve`, `memory_recall`, `memory_query`, `memory_semantic_query`, `memory_list_namespaces`, `memory_delete` |
| Code | `code_index`, `code_search`, `code_context`, `code_review_orchestrator` |
| Context and workflow | `context_manager`, `sequential_thinking`, `workflow_query`, `workflow_run` |
| Tools | `list_tools`, `invoke_tool`, `schema_read`, `oscal_subids` |
| Specialists | `specialist`, `rust_pro`, `python_pro`, `typescript_pro`, `gemini_query` |
| Health | `get_health` |
| Agents | several hundred `agent_<role>_<verb>` methods |

A listed operation is published, not proven to work.

## Not in this repository

The other thread's port commit `aa96a972` was not found in 3tchedDbus on
2026-12-14 (`git cat-file` reported it as not a valid object). Recent cognitive
commits that are present include `879e7d7f` (cognitive hot-10 on the MCP door).
