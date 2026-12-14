# op-http

> Central HTTP/TLS server for all op-dbus modules

| | |
|---|---|
| Path | `crates/op-http` |
| Package | `op-http` |
| Workspace member | yes |
| Source lines | 1040 |
| Entry | `crates/op-http/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-http: Central HTTP/TLS Server

This is the SINGLE source of truth for all HTTP/TLS handling in op-dbus.
All other crates export routers that get composed here.

Architecture:
```text
unified-server binary
    └── op-http (this crate)
        ├── TLS termination (rustls)
        ├── Middleware stack (CORS, tracing, compression)
        └── Router composition
            ├── /api/mcp/*    → op_mcp::create_router()
            ├── /api/chat/*   → op_chat::create_router()
            ├── /api/web/*    → op_web::create_router()
            ├── /api/tools/*  → op_tools::create_router()
            ├── /api/agents/* → op_agents::create_router()
            ├── /ws/*         → websocket handlers
            └── /*            → static files
```

## Top-level modules (4)

`middleware`, `router`, `server`, `tls`

## Used by

- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_http` rustdoc](../api/op_http/index.html).
The link works only after that build; `cargo doc` is not run by default.

