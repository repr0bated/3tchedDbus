# op-agent-relay

> Local gRPC messages, presence and build turns for the coding agents on this machine

| | |
|---|---|
| Path | `crates/op-agent-relay` |
| Package | `op-agent-relay` |
| Workspace member | no |
| Source lines | 2507 |
| Entry | `crates/op-agent-relay/src/main.rs` |

## Crate documentation

From the `//!` comments in `main.rs`:

Messages and presence between the coding agents on this machine.

Each agent's hook runs `op-agent-relay hook`, which reports that the agent
is here and hands back anything other agents sent it. Messages are held in
memory only until delivered, and recorded on Snowball in the background.
It also follows every agent's own session files, so that what the user tells
one agent reaches the others, and `recall` searches all of them.
The relay runs no tools and calls no sealed method. It listens on a Unix
socket in a directory only its owner can open.

## Top-level modules (5)

`build`, `hook`, `memory`, `relay`, `step`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-agent-relay/src/build.rs`: One build at a time across every agent, and no release that leaves out Public: fn `compiler_busy`, fn `run`.
- `crates/op-agent-relay/src/hook.rs`: One hook adapter per agent tool. The event names what the agent is doing in Public: enum `Kind`, fn `run`.
- `crates/op-agent-relay/src/main.rs`: Messages and presence between the coding agents on this machine. Public: mod `proto`.
- `crates/op-agent-relay/src/memory.rs`: Shared memory: what was said in every agent's sessions on this machine. Public: struct `Said`, fn `now_ms`, fn `agent_id`, struct `Watch`, fn `recall`, fn `redact`, POLL `Duration`.
- `crates/op-agent-relay/src/relay.rs`: The relay itself: who is here, and one bounded queue per agent. Public: PLUGIN `&str`, struct `Relay`, fn `ago`, fn `serve`, fn `to_proto`, fn `from_proto`.
- `crates/op-agent-relay/src/step.rs`: The orchestrator's base Zerolang step, which picks the worker for a job. Public: STATE `usize`, fn `fresh_state`, fn `choose`.

