# op-mcp-aggregator

> MCP Server Aggregator - proxies and aggregates multiple MCP servers behind a single endpoint

| | |
|---|---|
| Path | `crates/op-mcp-aggregator` |
| Package | `op-mcp-aggregator` |
| Workspace member | yes |
| Source lines | 5029 |
| Entry | `crates/op-mcp-aggregator/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-mcp-aggregator: MCP Server Aggregator

This crate provides an aggregator that proxies multiple upstream MCP servers,
presenting a unified tool interface while staying under Cursor's 40-tool limit.

#### Modes

##### Full Mode (Traditional)
Exposes all tools directly. Good for small tool sets (&lt;40 tools).

##### Compact Mode (Recommended)
Reduces 750+ tools to 4-5 meta-tools:
- `list_tools` - Browse available tools
- `search_tools` - Find tools by keyword  
- `get_tool_schema` - Get input schema for a tool
- `execute_tool` - Execute any tool by name

Benefits:
- ~95% context token savings
- Bypasses 40-tool limit entirely
- Works with Cursor, Gemini CLI, and any MCP client
- All tools remain accessible via execute_tool

#### Architecture

```text
┌─────────────────────────────────────────────────────────────┐
│                    op-mcp-aggregator                        │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              Mode: Compact / Full                     │  │
│  │  Compact: 4 meta-tools (list, search, schema, exec)  │  │
│  │  Full: All tools from all servers                     │  │
│  └───────────────────────────────────────────────────────┘  │
│                           │                                  │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              Profile Manager                          │  │
│  │  /profile/sysadmin → [systemd, network, dbus]        │  │
│  │  /profile/dev      → [github, filesystem, shell]     │  │
│  └───────────────────────────────────────────────────────┘  │
│                           │                                  │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              Upstream Registry                        │  │
│  │  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐     │  │
│  │  │ GitHub  │ │ Postgres│ │ Custom  │ │ Local   │     │  │
│  │  │ MCP     │ │ MCP     │ │ Server  │ │ Tools   │     │  │
│  │  └─────────┘ └─────────┘ └─────────┘ └─────────┘     │  │
│  └───────────────────────────────────────────────────────┘  │
│                           │                                  │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              Tool Cache (LRU + TTL)                   │  │
│  └───────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

#### Usage

```rust,ignore
use op_mcp_aggregator::{Aggregator, AggregatorConfig, ToolMode};

let config = AggregatorConfig::load("/etc/op-dbus/aggregator.json")?;
let aggregator = Aggregator::new(config).await?;
aggregator.initialize().await?;

// Get MCP tools (compact mode returns 4 meta-tools)
let mcp_tools = aggregator.get_mcp_tools(ToolMode::Compact).await?;

// Or use full mode for direct tool access
let all_tools = aggregator.get_mcp_tools(ToolMode::Full).await?;
```

## Top-level modules (7)

`aggregator`, `cache`, `client`, `compact`, `config`, `groups`, `profile`

## Used by

- [op-web](op-web.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_mcp_aggregator` rustdoc](../api/op_mcp_aggregator/index.html).
The link works only after that build; `cargo doc` is not run by default.

## README

Included verbatim from `crates/op-mcp-aggregator/README.md`. Its relative links point into the repository.

{{#include ../../../../crates/op-mcp-aggregator/README.md}}

