# op-mcp-door

> TLS-only MCP Streamable HTTP endpoint on the door; every tool call is a 3tchedFS call-file write

| | |
|---|---|
| Path | `crates/op-mcp-door` |
| Package | `op-mcp-door` |
| Workspace member | yes |
| Source lines | 6444 |
| Entry | `crates/op-mcp-door/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

`op-mcp-door`: the external MCP endpoint on the door.

TLS-only MCP Streamable HTTP in front; 3tchedFS call files behind. The
door opens no gRPC channel, D-Bus connection or bridge socket: whatever
serves a FUSE call behind the mount is not its concern.
Spec: `.kiro/specs/mcp-door-adapter/`.

## Binaries

- `op-mcp-door`

## Top-level modules (15)

`app`, `audit`, `canonical`, `catalog`, `classify`, `config`, `encode`, `fusecall`, `grants`, `identity`, `mcp`, `policy`, `readiness`, `server`, `toolsets`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-mcp-door/src/app.rs`: Assemble a [`Door`] from configuration. Public: READINESS_TTL `Duration`, fn `build_readiness`, fn `load_mounts`, fn `build_door`.
- `crates/op-mcp-door/src/audit.rs`: Append-only JSONL audit log (Requirement 11). Public: struct `AuditRecord`, fn `now_rfc3339`, struct `AuditLog`.
- `crates/op-mcp-door/src/canonical.rs`: Canonical JSON and argument hashing. Public: fn `canonical_json`, fn `sha256_hex`, fn `args_sha256`.
- `crates/op-mcp-door/src/catalog.rs`: Tool catalog generated from the mounted operation schemas (Requirement 4). Public: MAX_DOCUMENT `u64`, MAX_TOOL_NAME `usize`, TIER_MEMORY `&[&str]`, TIER_HOT `&[&str]`, META_TOOLS `&[&str]`, enum `SideEffect`, struct `Tool`, struct `Catalog`, fn `tool_name`, fn `arg_names`, fn `read_json`, fn `decode_component`.
- `crates/op-mcp-door/src/classify.rs`: Capability classes (design "Classes"; Requirement 7). Public: enum `Class`, PUBLIC_ALLOW_LIST `&[`, struct `Facts`, fn `classify`, fn `classify_with_allow_list`, fn `public_forbidden`, fn `has_command_arg`.
- `crates/op-mcp-door/src/config.rs`: Door configuration, resolved from the environment. Public: DEFAULT_LISTEN `&str`, DEFAULT_TLS_CERT `&str`, DEFAULT_TLS_KEY `&str`, DEFAULT_CONFIG_DIR `&str`, DEFAULT_STATE_DIR `&str`, DEFAULT_GRANTS_DOCUMENT `&str`, DEFAULT_TOOLSETS_PATH `&str`, DEFAULT_PUBLIC_RATE `u32`, DEFAULT_MAX_BODY `usize`, struct `Config`.
- `crates/op-mcp-door/src/encode.rs`: Path component encoding for 3tchedFS operation directories. Public: fn `encode_component`, fn `operation_dir`.
- `crates/op-mcp-door/src/fusecall.rs`: Client side of the 3tchedFS call-file contract (Requirement 3). Public: MAX_ARGUMENTS `usize`, MAX_RECEIPT `u64`, MOUNT_FORMAT `&str`, trait `CallHandle`, trait `CallOpener`, struct `FsOpener`, struct `MountSpec`, enum `CallError`, struct `Mount`, fn `validate_arguments`, fn `invoke`, fn `terminal_receipt`, and 1 more.
- `crates/op-mcp-door/src/grants.rs`: Door-side grants and elevation tickets (Requirements 9 and 10). Public: GRANT_GROUPS `&[&str]`, MAX_TICKET_LIFETIME `i64`, fn `now_unix`, fn `expand_grant_document`, struct `DurableGrants`, struct `PropertyConstraint`, struct `ArgsConstraint`, struct `EphemeralGrant`, struct `GrantQuery`, struct `GrantStore`, struct `Ticket`, enum `TicketError`, and 1 more.
- `crates/op-mcp-door/src/identity.rs`: Caller identity from OIA1 assertions (Requirement 12). Public: ASSERTION_HEADER `&str`, struct `Identity`, enum `AuthError`, struct `MountMap`, struct `Verifier`, fn `extract_assertion`, struct `NonceBindings`.
- `crates/op-mcp-door/src/lib.rs`: `op-mcp-door`: the external MCP endpoint on the door. Public: mod `app`, mod `audit`, mod `canonical`, mod `catalog`, mod `classify`, mod `config`, mod `encode`, mod `fusecall`, mod `grants`, mod `identity`, mod `mcp`, mod `policy`, and 3 more.
- `crates/op-mcp-door/src/main.rs`: `op-mcp-door` command line.
- `crates/op-mcp-door/src/mcp.rs`: MCP Streamable HTTP endpoints and meta-tools (Requirements 2, 6, 7.4, 7.5, 8). Public: SESSION_HEADER `&str`, TOOLSETS_HEADER `&str`, PROTOCOL_VERSIONS `&[&str]`, FORBIDDEN_OR_UNKNOWN `&str`, struct `ClientAddr`, enum `Endpoint`, struct `RateLimiter`, struct `Door`, fn `router`.
- `crates/op-mcp-door/src/policy.rs`: The single authorization function (Requirement 8). Public: struct `Caller`, enum `Purpose`, enum `Basis`, enum `DenyReason`, struct `Allowed`, enum `Decision`, struct `Policy`.
- `crates/op-mcp-door/src/readiness.rs`: Vector readiness for the hot coding and knowledge tools. Public: DEFAULT_QDRANT_REST_URL `&str`, PENDING `&str`, CODING_TOOLS `&[&str]`, KNOWLEDGE_TOOLS `&[&str]`, CODING_COLLECTIONS `&[&str]`, KNOWLEDGE_COLLECTIONS `&[&str]`, struct `Gate`, fn `default_gates`, fn `valid_collection`, trait `VectorProbe`, struct `GateStatus`, fn `probe_gate`, and 3 more.
- `crates/op-mcp-door/src/server.rs`: TLS-only listener (Requirement 1). Public: fn `load_tls`, fn `serve`.
- `crates/op-mcp-door/src/toolsets.rs`: Tiers, toolsets and the 50-tool cap (Requirements 5 and 6.2–6.4). Public: FORMAT `&str`, CAP `usize`, FULL_META `&[&str]`, LOADER_META `&[&str]`, struct `Tiers`, struct `Toolset`, struct `ToolsetFile`, COGNITIVE_SET `&str`, LAZY `&str`, MEMORY_SET `&str`, fn `generate`, struct `Toolsets`, and 4 more.

## Path dependencies

- [op-identity](op-identity.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_mcp_door` rustdoc](../api/op_mcp_door/index.html).
The link works only after that build; `cargo doc` is not run by default.

