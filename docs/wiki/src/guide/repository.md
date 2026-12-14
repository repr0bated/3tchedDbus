# The repository

The authoritative repository is **3tchedDbus**, checked out at
`/srv/git/3tchedDbus` on antix1 (owner, 2026-12-13). It replaces
`odbus-verified`. At the time of writing it had no git remote: work happens in
the local repository.

## Top-level layout

| Path | What it holds |
| --- | --- |
| `Cargo.toml`, `Cargo.lock` | The Rust workspace. |
| `crates/` | All Rust crates. See the [crate reference](../crates/README.md). |
| `deploy/` | runit service directories (`deploy/runit/`), golden release tooling (`deploy/lib/golden/`), decoy, Incus, OVS, TLS and other host configuration. |
| `activate-golden.sh` | The one command for deploying a new version (owner, 2026-10-14). See [Golden releases](../operations/golden.md). |
| `docs/` | Existing documentation, pulled into this book's Library unchanged. `docs/wiki/` is this book. |
| `.kiro/specs/` | Kiro specs (requirements, design, tasks). See [Specs](../specs/README.md). |
| `vendor/` | Vendored inputs: the `rovs-openflow` fork, the threetched source pin and patches, UI pins. |
| `scripts/` | Shell helpers, including `branch-policy.sh` and `feature-session.sh`. |
| `.githooks/` | Hooks that enforce the branch policy (`core.hooksPath`). |
| `AGENTS.md` | The rules for every agent working in the repo. Read first. |
| `HANDOFF.md` | The shared handoff between agents. Read second. |
| `SIGNALS.md`, `WISHLIST.md` | Observations, and the canonical task board (`OD-##`). |
| `README.md` | Project README. Parts are stale; see below. |

## The workspace

Observed 2026-12-14: the root `Cargo.toml` lists **45** workspace members
under `crates/`, plus the root `op-dbus` package. `op-uds-relay`, `op-ml` and
`op-gallery-gen` have manifests under `crates/` but are not members.

`AGENTS.md` and `README.md` give older counts (37 and 31). The generated
[crate reference](../crates/README.md) is built from the manifests each time
the book is built, so it is the current count.

Binary targets live in member crates, for example:

| Binary | Crate |
| --- | --- |
| `op-grpc-bridge`, `op-grants-materializer` | `op-grpc-bridge` |
| `op-web-server` | `op-web` |
| `opblob` | `op-plugins` |
| `3tched-fs` | `_3tched-fs` (directory `crates/_3tched-fs`) |
| `op-runit-systemctl`, `svd` | `op-runit-systemctl` |
| `op-public-record` | `op-state-store` |

A binary target or a runit directory is source inventory, not proof that it is
deployed. `deploy/runit` holds `enabled-services` and `retired-services` lists.

## Stale documents

`AGENTS.md` names these as stale; prefer `AGENTS.md` and source:

- `README.md`: crate count, the deleted `lovable` directory, `sudo service6`.
- Older deploy scripts and handoffs that mention s6. runit and `sv` are current.
- Anything mentioning `/dev/shm/plugin_schema.dat`, `live-schema.json` or
  `/dev/shm/opdbus/schemas` (retired schema design).
- Anything mentioning `OIB1`, `blob_ref` or `SessionIdentityBlob`
  (pre-2026-09-01; the envelope is now `SID1` / `SealedId`).
- Anything referencing `crates/op-web/ui/`, `zeroclaw-gui` or pairing codes.

More conflicts found while writing this book are in
[What this book could not confirm](../unconfirmed.md).
