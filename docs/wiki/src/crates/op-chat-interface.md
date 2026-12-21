# op-chat-interface

> Container chat Chat_Route (Rust). Headless chat-route binary woken by op-chat-responder; browser UI stays in 3tched.com.

| | |
|---|---|
| Path | `crates/op-chat-interface` |
| Package | `op-chat-interface` |
| Workspace member | yes |
| Source lines | 1615 |
| Entry | `crates/op-chat-interface/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Identity-bound chat interface backend (Chat_Route).

Owner architecture (2026-11-29): every sealed surface and this Chat_Route
crate live in odbus-verified. The browser UI stays in 3tched.com (GUI-only)
and consumes sealed schemas/capabilities from the blob. Spec records:
`.kiro/specs/identity-chat-interface/`.

Core rules:
- All op-dbus access is direct local file I/O on the identity's mounted
  3tchedFS views (a runtime mirror of SHM), never a subprocess CLI call
  and never another identity's mount.
- Credentials are obtained and used behind the FUSE operation surface.
  Raw credential material never enters this crate (Secret_Guard, task 3).
- The headless `chat-route --process-pending-turn` entrypoint binds no
  listener and accepts only backend-issued responder assignments.
- `--diagnose-receipt` opens the mount once and prints the typed receipt
  failure or bound identity for operators.

Tool_Registry is RETIRED (owner, 2026-11-09): there is no tool
registry and no registry pattern in this crate. A tool IS a plug-in —
when the identity-chat needs tools, each is implemented as a
one-file plugin (one .rs + one schema JSON, `*State` contract,
per-method `*Input`/`*Output` pairs, `dispatch_*_method`, `*_schema()`,
fail-closed), never as a registry, registry table or registry lookup.
`ToolKey` below names a plugin method (`plugin/method`); it is a
plugin identifier, not a registry key. The `registry` module and the
`RegistryEntry`/`RegistrySnapshot` types were removed with the
retirement; the credential registry in `guard` (Secret_Guard needles)
is a different component and stays.

## Binaries

- `chat-route`

## Top-level modules (6)

`errors`, `gate`, `guard`, `mounted`, `responder`, `types`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-chat-interface/src/bin/chat-route.rs`: Container-owned, headless responder. The notification relay launches exactly
- `crates/op-chat-interface/src/errors.rs`: Typed errors (spec task 2.2, D-19): exactly one of eight kinds, Public: enum `ErrorKind`, struct `TypedError`.
- `crates/op-chat-interface/src/gate/confirmation_gate.rs`: Confirmation_Gate (spec task 8.1): mutations are held server-side Public: CONFIRM_TTL_SECS `u64`, DIGEST_DOMAIN `&str`, fn `digest`, enum `FailedCheck`, struct `ConfirmationGate`.
- `crates/op-chat-interface/src/gate/mod.rs`: Confirmation_Gate (spec task 8.1). Property tests 8.2/8.3 deferred Public: mod `confirmation_gate`.
- `crates/op-chat-interface/src/guard/credential_registry.rs`: Partition-local held credential values (spec task 3.1). Public: struct `CredentialRegistry`.
- `crates/op-chat-interface/src/guard/mod.rs`: Secret_Guard (spec task 3): fails closed on credential material in Public: mod `credential_registry`, mod `secret_guard`.
- `crates/op-chat-interface/src/guard/secret_guard.rs`: `checkItem` detection (spec tasks 3.1, 3.5, 3.7): held values, Public: CHECK_LIMIT `Duration`, enum `OutputChannel`, enum `GuardVerdict`, enum `GuardErrorKind`, struct `SecretGuard`.
- `crates/op-chat-interface/src/lib.rs`: Identity-bound chat interface backend (Chat_Route). Public: mod `errors`, mod `gate`, mod `guard`, mod `mounted`, mod `responder`, mod `types`.
- `crates/op-chat-interface/src/mounted.rs`: Container-side access to the base's canonical, identity-bound FUSE client. Public: struct `BoundIdentity`, struct `MountedBackend`.
- `crates/op-chat-interface/src/responder.rs`: One container-owned turn, awakened out of band. The base owns assignment, Public: fn `process_pending_turn`.
- `crates/op-chat-interface/src/types.rs`: Shared types for the identity chat interface (spec task 2.2). Public: enum `ToolCallStatus`, struct `PendingToolCall`, enum `CredentialClass`.

## Path dependencies

- [_3tched-fs](_3tched-fs.md)
- [ai-sdk](ai-sdk.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_chat_interface` rustdoc](../api/op_chat_interface/index.html).
The link works only after that build; `cargo doc` is not run by default.

