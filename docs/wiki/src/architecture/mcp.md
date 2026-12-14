# MCP (retired)

Sources: `AGENTS.md`, "MCP retired — initial setup error (owner correction
2026-10-28)" and its one exception (owner, 2026-12-06);
[FUSEFS.md](../library/docs/FUSEFS.md) ("MCP is retired"); crate page
[op-mcp-door](../crates/op-mcp-door.md).

## Retired

There is no MCP interface. MCP was part of the initial setup in error and has
been replaced by [3tchedFS](3tchedfs.md). Do not build on, document as current
or re-enable:

- the bridge's `/mcp` endpoint
- the `3tched-fs mcp` subcommand
- router MCP bundles
- in-process cognitive or compact MCP
- any shim pointing external clients at `op-assistant-grpc`

## The one exception

Owner, 2026-12-06: a **per-identity** MCP endpoint for ZeroClaw's chat agents.

- ZeroClaw (`threetched`) is the MCP client for tool calling in chat.
- The bridge may serve one MCP endpoint per identity agent, listed only in that
  agent's `mcp_bundles`.
- Its tools are generated from that identity's sealed 3tchedFS namespace.
- Every `tools/call` enters `Runtime::call` as that identity, passes the
  tracker and JEV, runs in the identity's own container and completes only on
  the bridge receipt.
- A call is accepted only while the tracker holds an admitted `Running` chat
  turn for that identity.

This does not re-enable any of the retired surfaces above or any MCP door for
external clients. Research: `reports/ZeroClaw gateway vs MCP tool calling.md`.

## Crates with MCP in the name

| Crate | Note |
| --- | --- |
| `op-mcp-door` | TLS MCP Streamable HTTP door; its tool calls are 3tchedFS call-file writes. |
| `op-mcp`, `op-mcp-aggregator` | Still workspace members. Their status against the retirement was not checked for this book. |

Commit `879e7d7f` added a cognitive "hot-10" set on the MCP door. How that fits
the exception above was not checked for this book.
