# Copies, caches, indexes and polling — 2026-12-24

Owner rule being applied: **the plugin is the one source of truth; no copies, no caches, no indexes,
no polling, no waiting, no recovering the past.**

Three tiers set the order, not one axis:

1. **Schema (no exceptions)** — any second schema declaration or restated shape is a removal/derive
   candidate, always first.
2. **State** — an index over SHM blobs is fine while it holds no derived content.
3. **Cache** — drifts by default; survives only if something forces it (a client library — the exact
   dependency is named below), and is rebuilt from 1 or 2.

Read-only. Each row was read first, then asked two questions with the binary (`judge` argv JSON,
`noul` + `criteria`, `model: jev-1.14.0`, thresholds 0.7/0.3): `is_restated_schema` and
`what_derives_it_instead`. The earlier copy/block pair is kept where it still informs the tier.
"Thin" = band score or no concrete replacement.

## Tier 1 — restated schema (remove or derive)

| path:line | thing | `is_restated_schema` | derives from | note if thin |
| --- | --- | --- | --- | --- |
| `3tched.com src/container-chat/desktop/xfce-catalog.ts:1-105` | hand-written zod catalog: props for `DesktopWorkspace`, `DesktopPanel`, `DesktopWindow`, `TerminalPane`, `PixelViewport` (the first four also need no schema at all) and params for all 7 actions — while `desktop_stream.rs` builds the same spec (`build_spec`) and parses the same action names (`CatalogAction` serde, `execute_action`) | **0.91** | generate from the bridge's `build_spec` (0.57) or the sealed `json_render` schema via `z.fromJSONSchema` (0.41) — `keep_hand_written` **0.02** | **yes** — the two answers split 0.57/0.41, but both are "derive, not hand-write"; the handoff doc already calls this "a **second** catalog and registry" (`docs/xfce-render-loop-handoff-20261224.md:626`). Both copies must say `imageUrl`/`capturedAt` before the wire does anything new |
| `3tched.com src/container-chat/app/render-stream.ts:10-16,56-73` | restates the door's chunk vocabulary: `TurnStatus` strings, `TurnMeta {model,provider,status}`, and a one-by-one field remap of `data-state` (`plugin_id`, `object_path`, `change_type`, `schema_hash`, `catalog_hash`, `state_generation`) whose producer is `container_ui_door.rs:1485` `state_chunk` | **0.91** | a generated proto/chunk type instead of hand-typed fields — 0.90, `keep_local_types` 0.10 | no — a renamed chunk field on the door breaks the panel silently, because the remap defaults every unknown field |

Not schema, for contrast: `sealed-catalog.ts:12-26` is the derive path that already exists —
`catalogFromSealed` builds the catalog from the `json_render.list_components` receipt with
`z.fromJSONSchema`. `ChatCanvas.svelte:21` `hostCatalog` is the *only* declaration of its
host-only components (`host_restated` **0.21**), so it stays inline (0.79); it is not a second copy.

## Tier 2 — state (the file row is deprecated; the reads stay)

| path:line | thing | `is_a_copy_or_cache` | keep because | note |
| --- | --- | --- | --- | --- |
| **DEPRECATED** — `/var/lib/zeroclaw/config.toml` `[agents.<name>].model_provider`, read per call via `/api/config` (`gateway_chat.rs:70`) and returned by `PickerSelection` | bindings and the picker | picker state **0.06** — a method result, `threetched.rs:94`, no store written | config is authoritative over the picker (choice **1.00** vs `picker_selection_state` 0.00) | **the file is deprecated (0.92), the binary's artifact (`file_artifact` 0.92): read via `config.get` on the pass-through.** The method exists (`method_exists` 0.97; the obvious choice is `config.get` 0.74) and nothing under `crates/` calls it yet (`no_caller` 0.74) — the gap is wiring. Switching costs **0.82** because the picker wants a whole document (providers.models profiles), so it needs `config.list` or several path reads, not one `config.get` |
| `gateway_picker.rs:301` `selection_target` | resolves a model to a profile inside that same live document | validation against a copy: **0.14** | validates against the source doc (0.94), not a copy | gates what `PickerModels` advertises and what `PickerSelect` can commit (**0.91**) |
| `op-plugins/src/state_plugins/model_registry.rs:1-15` | Cozo catalog of providers/models | copy **0.90**, but the sealed record code reads | it *is* the home the cache row points at | refreshed on demand; an unreachable provider keeps its last list |
| `op-chat-interface/src/responder.rs:48-63` `chat_canvas_profile` | reads `/fields/chat_canvas_profile/default` out of the sealed `json_render` schema, requires `3tched-chat-canvas-v1`, serialises it into the prompt | **0.49** (band) | `keep_reading_sealed_schema` 0.78 vs compiling a second profile 0.22 | **yes** — band; still the right side of the line because the sealed schema is the only copy |

Timed readers (polling) — neither schema nor index; they are the missing notification:

| path:line | poll | blocks |
| --- | --- | --- |
| `mounted.rs:928,957`, `mount_door.rs:40,343,367`, `dispatch.rs:240,280` | `PROGRESS_POLL` 60 ms / 50 ms, `PROGRESS_START` 5 s — three copies of one interval re-reading a state document | **0.73**; replace with `on_change_notify` **0.98** |
| `desktop_stream.rs:29,831-852` | 650 ms ticker: four forked X probes per tick plus `import` per focused/new window | **0.81**; replace with X `ConfigureNotify`/`PropertyNotify` subscription **0.98** |
| `desktop-link.ts:151` | `pending`-once gate before `presented` | 0.86; `keep_credit_gate` 0.54 vs complete-frame record 0.46 (thin) |
| `session.ts:83` | `MAX_RECONNECTS = 10` | 0.60; resume from server epoch 0.81 |

## Tier 3 — caches (drift by default)

| path:line | thing | tier | forced by | rebuilt from | note if thin |
| --- | --- | --- | --- | --- | --- |
| `SCHEMA-TAG-ROUTING-CODE.md` (2 732 654 B, mtime 2026-12-13) | pasted source collection from 2026-11-01 | cache of source, **and** a duplicate of schema-level truth | nothing — no build reads it | the live crate sources | drift is **proven**: it still shows `pub mod chat_router;` and 361 `chat_router` hits while `state_plugins/chat_router.rs` is gone. `is_a_copy_or_cache` 0.58, `blocks_now` 0.54, both band — thin. Ranks above the model cache because its drift is proven, not assumed |
| `/var/lib/zeroclaw/data/state/models_cache.json` (38 839 B, mtime 2026-12-09) | `{"entries":[provider, models[]]}` | **tier 3 cache, forced** (tier choice 0.69) | the **`threetched gateway`** process, pid 6225 — its own strings are the writer: "Failed to create state dir for model cache", "models_cache.json", temp-file + rename; the repo's Rust never touches it (**0.80**) | `model_registry.list_models` discovery — but "fully derivable" only scores 0.42, band | **yes** — drift is *lower* than the 15-day mtime suggests: the file still holds models added later (deepseek-v4.1-flash, glm-5.3-flash, gpt-6-luna all appear), `is_a_copy_or_cache` 0.39 on freshness. So the honest action is "make the gateway read the catalog", not "delete the file" |
| `codex-session-01a1a37e-….md`, `codex-session-01a1a60a-….md` (1.3 MB + 2.2 MB) | two verbatim Codex conversations at the repo root | cache of the past | nothing; no `AGENTS.md`/`README.md` pointer | delete outright 0.73 (`move_under_docs_archive` 0.26) | `is_a_copy_or_cache` 0.74, `blocks_now` 0.38 — no thin flag, but note nothing points at them, which is *why* they mislead |

## What the tiers settle

Only two rows are real schema duplications, and both are on the UI side of a wire whose producer is a
hand-built Rust blob: the desktop catalog and the chunk field remap. Everything `desktop_stream.rs`
emits is the stringly-typed stand-in for a schema that no side derives from a sealed declaration — that
is the upstream fix, and the two tier-1 rows inherit it.

The picker invariant survives — nothing stores a `PickerSelection`, and `selection_target` resolves
inside the document it is handed. But **the document's source is deprecated**: `config.toml` is the
gateway's artifact and the read belongs on the pass-through (`config.get` / `config.list`; 0.92
deprecated, 0.82 switch cost, no caller yet). The one cache that would matter (`models_cache.json`) is
forced by the gateway library itself — "make the library read `model_registry`", not a deletion — and
the doc mirrors are unfollowed by any build, with proven drift in the big one.

The picker matters downstream: the pair it commits is the provider/model the browser's chat stream
runs on, so a pair validated against the file is how a dead `PROVIDER_ERROR` turn ships (see
`docs/browser-entry-map-20261224.md` §3).
