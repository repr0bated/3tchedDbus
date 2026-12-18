# The door and the runtime

Sources: `AGENTS.md`, "Ingress, tracker and egress (owner, 2026-11-22)" and
"Identity injection"; `crates/op-grpc-bridge/src/runtime.rs`,
`runtime_checkpoint.rs`, `interceptor.rs`, `tracker_hub_tests.rs`;
crate pages [op-grpc-bridge](../crates/op-grpc-bridge.md) and
[op-execution-tracker](../crates/op-execution-tracker.md).

## The door

`op-grpc-bridge` serves the TLS door on `:8090`. It is the sole ingress. Every
call, whatever its origin, enters `Runtime::call` in
`crates/op-grpc-bridge/src/runtime.rs`:

- door `CallMethod`, `Mutate` and `SetProperty`
- 3tchedFS call files and `PluginV1.CallWithOperationId` on the shared plugins bus
- agents, workflows and workstacks
- nested calls and the exchange point

The UI talks to the door through one generic method,
`PluginService/CallMethod` over gRPC-Web, carrying exactly one OIA1 or SID1
credential. On the HTTP pages at `:8080`, op-web's same-origin connector
forwards the unchanged identity metadata to the door; it never mints or selects
an identity.

## Session and identity injection

The decoy mints the sealed identity; the `:8090` interceptor anchors the
session and writes the identity metadata (`anchor_verified_human_session` and
`insert_identity_metadata` in `interceptor.rs`). OIA1 is the decoy's signed
peer proof; SID1 is the session identity for that key. See [Identity](identity.md).

`AGENTS.md` records that on 2026-09-25 source and live state did not match:
the interceptor still minted genesis server-side when no session existed. This
book did not re-check that.

## Admission and egress

```text
Runtime::call
  -> execution tracker commits Running
  -> JEV: appropriate, authorized, safe?
  -> Runtime::call_owned      (core operations and BackendContexts exist only here)
       backend dispatch: D-Bus, FUSE, network, provider/LLM, tunnel effects
  -> ReceiptCompleted commit + sled ledger append   (one action)
```

- The execution tracker is the sole gate before real egress. Backend dispatch
  happens only in `Runtime::call_owned`, after the tracker commits `Running`.
- The tracker's `ReceiptCompleted` commit and the sled ledger append are one
  action: `runtime_checkpoint.rs` `checkpoint_record` calls
  `runtime_sled_ledger::append_from_tracker`, the sole writer.
- Personal-mode calls, personal namespaces and soul writes are filtered inline
  and never reach the sled or its vectors.
- `tracker_hub_tests.rs` enforces this. Do not add a second path. The spec is
  `.kiro/specs/identity-chat-interface`, Requirement 34, tasks 27.7.

JEV is the in-process judge (`jev.rs` in the bridge) that admits or refuses a
call. See [Chat and UI](chat-and-ui.md).

## State after a call

MutationEngine folds the authoritative backend result into the full state tree,
including child objects, and commits it to SHM before any change notification.
Subscriptions read committed SHM, so an event payload is never a second source
of state. See the Library page [architecture flow](../library/docs/architecture-flow.md).

## Not the door

Observed and recorded in `AGENTS.md` (2026-11-27): host `op-grpc-bridge` on
`10.0.0.2:20000` and `:20001`, `op-web-server` on `10.0.0.2:8080`, and incusd on
`100.96.0.5:8443` are not the browser UI. The browser UI is the container's own
`https://127.0.0.1:8443/`. See [Networking](networking.md).
