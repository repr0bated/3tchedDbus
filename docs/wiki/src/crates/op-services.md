# op-services

> System-wide runit service manager

| | |
|---|---|
| Path | `crates/op-services` |
| Package | `op-services` |
| Workspace member | yes |
| Source lines | 1429 |
| Entry | `crates/op-services/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-services: System-wide runit service manager.

## Binaries

- `op-services`
- `op-svctl`

## Top-level modules (4)

`grpc`, `manager`, `schema`, `store`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-services/src/bin/op-services.rs`: op-services daemon
- `crates/op-services/src/bin/op-svctl.rs`: Runit service-manager gRPC client.
- `crates/op-services/src/grpc/auth.rs`: Admission for the standalone compatibility transport. Public: SEALED_ID_METADATA_KEY `&str`, trait `CredentialVerifier`, struct `FailClosedVerifier`, fn `authorize`.
- `crates/op-services/src/grpc/mod.rs`: gRPC server Public: mod `auth`, mod `server`, mod `proto`.
- `crates/op-services/src/grpc/server.rs`: gRPC server implementation Public: struct `GrpcServer`.
- `crates/op-services/src/lib.rs`: op-services: System-wide runit service manager. Public: mod `grpc`, mod `manager`, mod `schema`, mod `store`.
- `crates/op-services/src/manager/mod.rs`: Service manager core
- `crates/op-services/src/manager/service_manager.rs`: Core runit service manager. Public: struct `ServiceManager`, struct `ServiceEvent`.
- `crates/op-services/src/schema/mod.rs`: Service Manager Schemas
- `crates/op-services/src/store/mod.rs`: JSON flat-file service store. Public: struct `Store`.

## Path dependencies

- [op-identity](op-identity.md)
- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_services` rustdoc](../api/op_services/index.html).
The link works only after that build; `cargo doc` is not run by default.

