# Copies, caches, indexes and polling — 2026-12-24

Owner rule being applied: **the plugin is the one source of truth; no copies, no caches, no indexes,
no polling, no waiting, no recovering the past.**

Read-only. Each item was read/looked at first, then judged on two axes with the binary
(`judge` argv JSON, `noul` + `criteria`, `model: jev-1.14.0`, thresholds 0.7/0.3):
`is_a_copy_or_cache` = does it repeat state that already has a real home; `blocks_now` = does
something live depend on it today. Rows are ordered by the first axis, strongest duplication first.
"Thin" marks a band score or an answer the model gave without a concrete replacement.

## Removal candidates — duplicate sealed or owned state

| path:line | thing | `is_a_copy_or_cache` | `blocks_now` | replace with | note if thin |
| --- | --- | --- | --- | --- | --- |
| `/var/lib/zeroclaw/data/state/models_cache.json` | ZeroClaw's own `{"entries":[{"model_provider":…,"models":[…]}]}` file, 38 839 B, **mtime 2026-12-09** — 15 days older than the `config.toml` beside it; no repo source reads it | **0.67** (band) | **0.12** | `model_registry.list_models` / `list_providers` through the mount (0.65; `keep_file` 0.27) | **yes** — 0.67 is band, and the file is ZeroClaw's, so "replace" means stopping to consult it, not deleting it from under the binary |
| `SCHEMA-TAG-ROUTING-CODE.md` (2 732 654 B, mtime 2026-12-13) | pasted source collection from 2026-11-01 ("This is a source collection, not a new implementation") | **0.58** (band) | **0.54** (band) | the live crate sources and their module tree (0.61; `delete_outright` 0.31) | **yes** — both axes in band; hard evidence it is stale: it still carries `pub mod chat_router;` and 361 `chat_router` hits while `state_plugins/chat_router.rs` no longer exists |
| `codex-session-01a1a37e-….md`, `codex-session-01a1a60a-….md` (1 322 203 B + 2 164 851 B) | two verbatim Codex conversations at the repo root | **0.74** | 0.38 | delete outright (0.73; `move_under_docs_archive` 0.26) | no — but nothing points at them: neither `AGENTS.md` nor `README.md` names them, only the rename inventory lists them among files to skip |

## Polling and waiting in live loops

| path:line | thing | `is_a_copy_or_cache` | `blocks_now` | replace with | note if thin |
| --- | --- | --- | --- | --- | --- |
| `crates/_3tched-fs/src/mounted.rs:928,957`, `crates/op-grpc-bridge/src/mount_door.rs:40,343,367`, `crates/_3tched-fs/src/dispatch.rs:240,280` | `PROGRESS_POLL` 60 ms (mounted, mount_door) and 50 ms (dispatch), plus `PROGRESS_START` 5 s: three loops re-reading a *state document* to notice it changed | **0.84** | **0.73** | a change notification from the state commit (0.98; `keep_poll` 0.01) | no — the strongest verdict in the set; three separate copies of the same interval is itself the smell |
| `crates/op-grpc-bridge/src/desktop_stream.rs:29,831-852` | `POLL_INTERVAL` 650 ms ticker: four forked probes per tick (`xrandr`, `wmctrl -d`, `wmctrl -lGx`, `xprop`) plus an ImageMagick `import` per focused/new window every 3 s, then a JSON Patch diff | **0.97** | **0.81** | X11 event subscription — `ConfigureNotify`/`PropertyNotify` on the root (0.98) | no — note the honest part: X11 pushes no geometry/focus events, so today's queries are the only source; the patch diff is emitted only from the tick |
| `3tched.com …/app/desktop-link.ts:151` | `pending`-once gate: a frame is presented only when its tile count reaches zero | **0.90** | **0.86** | JEV splits: `keep_credit_gate` 0.54 vs `server_side_complete_frame` 0.46 | **yes** — coin flip; it is already the credit protocol's own gate, so the only real alternative is never beginning a frame the server cannot finish in one record |
| `3tched.com …/app/session.ts:83,265,271,394,399,569` | `MAX_RECONNECTS = 10` with retry backoff | **0.17** (not really a copy) | 0.60 | resume from the server's frame/epoch instead of counting retries (0.81) | no — a retry ceiling the server does not hold |

## Named for completeness — not copies

| path:line | thing | `is_a_copy_or_cache` | `blocks_now` | verdict |
| --- | --- | --- | --- | --- |
| `/var/lib/zeroclaw/config.toml` (`[agents.<name>].model_provider`) vs `PickerSelection` | bindings vs picker state | `PickerSelection` **0.06** — it is a method *result*, `op-plugins/…/threetched.rs:94`, no store written | **0.97** reads follow config | **config.toml is authoritative** (choice 1.00 vs `picker_selection_state` 0.00); the picker re-reads it per call over `/api/config` |
| `crates/op-grpc-bridge/src/gateway_picker.rs:301` | `selection_target` validating from the config document | **0.14** — not validation against a copy | **0.91** — gates what `PickerModels` advertises and what `PickerSelect` can commit | validates against the source: the same per-call live document (0.94). Keep as-is |
| `crates/op-plugins/src/state_plugins/model_registry.rs:1-15` | the Cozo provider/model catalog | **0.90 copy** — but it *is* the sealed record code reads | it is the thing `models_cache.json` duplicates | keep; it is the home the first row should point at |

## What the two axes say together

The three duplication rows are the only ones where `is_a_copy_or_cache` clears `blocks_now` — that
is what a removal candidate is. Everything in the polling block scores high on both, so polling is
not duplication but the missing notification: the fix is `on_change_notify` (0.98) and X event
subscription (0.98), not deleting the loops. The config/PickerSelection pair is the one place where
the "copy" suspicion is already false, and `selection_target` already validates against the live
document rather than a copy of it.
