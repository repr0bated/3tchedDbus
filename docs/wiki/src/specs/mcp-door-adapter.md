# `op-mcp-door`: external MCP endpoint on the door, FUSE behind it

Spec `mcp-door-adapter`, source `.kiro/specs/mcp-door-adapter/` (design.md, requirements.md, tasks.md).

**Status:** APPROVED FOR IMPLEMENTATION. Owner request of 2026-11-19 ("write then implement agentically, stop if there is a blocker I need to resolve"). Implementation authorizes source, tests and repo-only deploy templates. It authorizes no seal, reseal, activation, service install or start, grant change on the live host, or edit of the bridge, 3tchedFS, `op-tunnel-mux` / `op-tunnel-door`, ZeroClaw, `cozo-ublk`, pools, the seed or the overlay.

## Introduction

External clients (Cursor, other IDEs, LLM agents) lost every cognitive tool
when the bridge's `/mcp` route was unwired in `66f1d99` ("Fresh bridge",
2026-10-29). Internal traffic now runs entirely over 3tchedFS call files. The
door (TLS ingress) is still needed for external connections, and is now
quiet.

`op-mcp-door` is a new, standalone binary and crate. It is the external MCP
endpoint on the door: MCP Streamable HTTP over TLS only, on its own port by
default. Behind it there is only FUSE: every tool call becomes one write to
a `plugins/<p>/operations/<m>/call` file on the caller's mount and one
receipt read from the same handle. The door never speaks gRPC, D-Bus, or any
bridge socket itself, and does not depend on the lungs socket. What serves a
FUSE call behind the mount (the bridge, over D-Bus or gRPC) is not the door's
concern.

In scope: tool generation from the mounted operation schemas; two endpoints
(`/mcp/full` curated, `/mcp/loader` five meta-tools); a toolsets file
generated from the catalog; a capability class taxonomy with a `public` class
and a hard deny-list; one `authorize()` used by every list, search, describe,
load and call path; a door-side grant store scoped by identity, tool,
arguments, time and call count; per-call elevation tickets for `shell`,
`exec`, `admin` and `secret`; an append-only JSONL audit log; runit service
and log-service templates under `deploy/`.

Out of scope: routing inside `op-tunnel-door` (ALPN/SNI demux or a new
splice), any bridge change, any 3tchedFS change, resealing capabilities,
SID1 verification, starting the bridge, Qdrant or NotebookLM, and installing
anything on the live host.

## Requirements (12)

- Requirement 1 — TLS-only door endpoint
- Requirement 2 — MCP Streamable HTTP
- Requirement 3 — FUSE-only dispatch
- Requirement 4 — Tools generated from operation schemas
- Requirement 5 — Toolsets and tiers
- Requirement 6 — Two endpoints
- Requirement 7 — Capability classes and the public class
- Requirement 8 — One authorization function
- Requirement 9 — Door-side grants
- Requirement 10 — Per-call elevation tickets
- Requirement 11 — Audit log
- Requirement 12 — Identity

## Design sections

- Interim pieces (Wonder's shared FUSE contracts)
- Owner corrections (2026-11-19), which override the audit
- Overview
- Components and interfaces
- Data models
- Error handling
- Deploy templates (Req 11.4)
- Testing strategy
- Out of scope / blockers for later
- Open questions (owner)

## Tasks: 14 of 15 done

Open tasks (first line of each, up to 20):

- 15. Switch to Wonder's toolset projection when the shared FUSE contract

