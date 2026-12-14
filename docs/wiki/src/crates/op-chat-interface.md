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

## Path dependencies

- [_3tched-fs](_3tched-fs.md)
- [ai-sdk](ai-sdk.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_chat_interface` rustdoc](../api/op_chat_interface/index.html).
The link works only after that build; `cargo doc` is not run by default.

