# Deprecated-name inventory — the rename to Malkovich

Read-only inventory taken 2026-12-24 on `dev` (`/srv/git/3tchedDbus`).
Scope: every variant of the old name, classified by the model it encodes.

The owner's decision: the container is the identity, the container is the
perspective, and Malkovich is that vessel — the control plane that is always on,
root without execution rights, delegating. The old names belong to the era of "a
personal assistant behind a bus", where reaching the control plane meant going
somewhere else. Under the mount the identity does its own I/O as itself, so the
naming to keep is the vessel's and the naming to retire is the transport's.

Two classes, no third:

- **vessel/vantage** — the identity, its container, its mount, its perspective,
  the chatbot that looks out, the delegator that stands behind an execution
  agent. Rename to `Malkovich`.
- **bus/transport** — anything that only makes sense if something is reached
  somewhere else: wire packages, service names, socket paths, the message `role`
  of an LLM. Rename only when it is not a live runtime identifier; otherwise it
  is listed here and kept.

## Totals

| Variant | Files | Occurrences | Class |
| --- | --- | --- | --- |
| `3tchedDbus` | 18 | 29 | vessel (repository/personality) |
| `3tcheddbus` | 0 | 0 | — |
| `threetcheddbus` | 0 | 0 | — |
| `THREETCHEDDBUS` | 0 | 0 | — |
| `threetched-dbus` | 0 | 0 | — |
| `3tched-dbus` | 0 | 0 | — |
| `3tchedCtlChatbot` | 232 | 1387 | vessel (the control-plane container, now `Malkovich`) |
| `3tchedctlchatbot` | 1 | 1 | same, one `rg -i` pattern |
| `assistant` (lowercase) | 167 | 8666 | mostly bus (LLM message role, wire package) |
| `Assistant` (capitalised) | 60 | 188 | vessel when it names the control plane; bus as `Role::Assistant` |

The two spellings `3tcheddbus`/`threetcheddbus` and the hyphenated
`threetched-dbus`/`3tched-dbus` do not occur anywhere; nothing to migrate.

Live state checked before anything that resolves a container: `sudo incus list`
shows `Malkovich` RUNNING and `Malkovich-retired-20261222` STOPPED. No instance
is named `3tchedCtlChatbot`, `3tchedChatbot` or `3tchedCockpitBot`. The source
constant is already `CONTROL_PLANE_NATIVE_NAME = "Malkovich"`
(`crates/op-cozo-store/src/identity_transactions/container_rename.rs:5`), with
`HISTORICAL_CONTROL_PLANE_NATIVE_NAME = "3tchedCockpitBot"`.

## (a) Source identifiers

| File:line | Occurrence | Class | Action |
| --- | --- | --- | --- |
| `crates/op-cozo-store/src/identity_transactions/native_creation.rs:44` | `Some("3tchedCtlChatbot" \| HISTORICAL… \| CONTROL_PLANE…)` | bus: accepted persisted container names | keep |
| `crates/op-grpc-bridge/src/runtime_creation.rs:103` | same alternation | bus | keep |
| `crates/op-grpc-bridge/src/runtime_identity_clean.rs:116` | `native_name == "3tchedCtlChatbot"` | bus | keep |
| 42 files, 392 occurrences | `op-assistant-grpc` (crate, binary, module paths) | bus: wire package name | keep |
| `crates/ai-sdk/src/message.rs:12`, `crates/op-agents/src/inference.rs:11` | `Role::Assistant` | bus: LLM role enum | keep |

No variable, constant or fixture value carries the personality name except the
guards above.

## (b) Repository-relative paths and file names

| Occurrence | Count | Action |
| --- | --- | --- |
| `/srv/git/3tchedDbus` (absolute checkout path) | 12 | keep — the checkout is not moved |
| `3tchedDbus-feature` (sibling worktree) | 2 | keep — a real directory name |
| `crates/op-assistant-grpc/` | — | keep |
| `crates/op-assistant-grpc/proto/assistant/*.proto` | 9 | keep |

## (c) Documentation

Vessel prose, renamed (`3tchedDbus` → `Malkovich`, `3tchedCtlChatbot` → `Malkovich`
where the sentence means the container):

- `AGENTS.md:488` branch-policy heading; `AGENTS.md:380` the control-plane
  definition sentence (`Assistant` → `Malkovich`).
- `docs/wiki/book.toml:3`; `docs/wiki/src/glossary.md:6`;
  `docs/wiki/src/guide/repository.md:3`; `docs/wiki/src/guide/what-is-3tched.md:34,36`;
  `docs/wiki/src/introduction.md:4`; `docs/wiki/src/operations/antix1.md:57`;
  `docs/wiki/src/architecture/perspective.md:37`;
  `docs/wiki/src/architecture/cognitive.md:70`;
  `docs/wiki/src/architecture/compliance.md:45`;
  `docs/wiki/src/unconfirmed.md:20,39,42`;
  `docs/wiki/src/guide/branch-policy.md:3`.
- `docs/src/operations/network.md:90,94` (the container that carries `eth0`, the
  root chatbot that stays put).
- `docs/ONE-REPO-RECONCILIATION-20261030.md:20`.
- `hackathon/SPARK-BRIEF.md:34,188`; `hackathon/docs/3TCHED-RESOURCES.md:8`;
  `hackathon/docs/ETCHED-HACKATHON.md:43,63,89,96,107,109`;
  `hackathon/docs/RUNTIME.md:69`; `hackathon/docs/SUBSIDIARY-SLED.md:41`.
- `etched-in-schema/SPARK-BRIEF.md:28`; `etched-in-schema/docs/3TCHED-RESOURCES.md:8`;
  `etched-in-schema/docs/RUNTIME.md:64`; `etched-in-schema/docs/SUBSIDIARY-SLED.md:37`.
- The `//!` module docs of `crates/op-assistant-grpc/src/*` and its
  `Cargo.toml` description, where "the Assistant" is the control plane that the
  gateway fronts and the caller that returns JSON (`Malkovich`) — the crate,
  binary, `AssistantClient`, `AssistantGrpcServer` type names and `assistant.v1`
  wire package stay.

Left as dated records (a transcript or a ledger row says what was true then):

- `reports/**`, `evidence/*.jsonl`, `codex-3tchdfs.md`, `codex-session-*.md`,
  `AGENTS.md.bk` — 100 of the 232 files carrying `3tchedCtlChatbot`, including
  copies of files as installed elsewhere.
- `SIGNALS.md`, `WISHLIST.md` — append-only ledger rows.
- `README.md` carries neither name.

## (d) Runtime identifiers

Kept, not renamed in this change (a rename here is a live change):

| Identifier | Where | Class |
| --- | --- | --- |
| `Malkovich \| 3tchedCockpitBot \| 3tchedCtlChatbot \| 3tchedChatbot \| ID-*` name alternation | `deploy/runit/identity-roots/run:111,166`, `deploy/runit/libexec-3tched/op-identity-root:826`, `deploy/scripts/bind-instance-root.sh:15`, `deploy/scripts/prepare-chatbot-adoption.sh:16`, `deploy/scripts/provision-workspace-subscriber.sh:41,104`, `deploy/scripts/sync-instance-upgrade.sh:57,58` | bus: resolves persisted bindings, journals and sled records by their recorded name |
| `cap.identity.chatbot.feed.loop`, `cap.identity.chatbot.feed.purge` | grant files, source | bus: capability strings |
| `/org/opdbus/v1/plugins/<name>` (117 files) | catalog | bus: D-Bus object paths |
| `OPDBUS_*`, `COGNITIVE_*` (116 keys) | runs, env | bus |
| `/dev/shm/opdbus/...` | catalog | bus |
| runit `incus-ct-assistant`, `uds-assistant` | `deploy/runit/` | bus: `sv` service names |
| `package assistant.v1`, `AgentService`…`TaskService` | `proto/assistant/*.proto` | bus: protobuf package and gRPC services |
| `control-plane-chatbot` display alias | `deploy/security/capability-grants.json:1366`, `deploy/config/container-socket-contracts.json:44` | bus: a role word, not the old name |
| `OPDBUS_NOTEBOOK_PROJECT_ROOT=/srv/git/3tchedDbus` | `deploy/runit/notebook-sources-sync/run:14` | bus: env value is the unchanged path |

Not touched, because they are not the old name: `3tchedFS` /
`crates/_3tched-fs` / `_3tched_fs` (our digit-spelled filesystem), `threetched`
(the ZeroClaw-backed family), `3tched.com`, `3tchedChatbot`, `3tchedCockpitBot`,
`op-dbus`, `opdbus`, `odbus-verified`.

## (e) UI package names

`/srv/git/3tched.com`: `package.json` name is `3tched.com`; no file there
contains `3tchedDbus`, `3tchedCtlChatbot`, `3tched-dbus` or `threetched-dbus`.
No UI-side change.

## Stop check

No runtime identifier must change for the rename to be true: the container is
already `Malkovich`, and every remaining old spelling is either prose or an
acceptance set for historical names. Proceed.
