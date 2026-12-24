# Render API gap — what the library already ships, 2026-12-24

Read-only comparison of our render pipeline against the installed `@json-render`
and `ai` APIs. Versions read from `node_modules`:

| Package | Installed |
|---|---|
| `@json-render/core` | **0.20.0** |
| `@json-render/svelte` | **0.20.0** |
| `ai` | **7.1.1** |

Every API below was checked in the installed typings, not in documentation prose.
Where a piece we hand-rolled duplicates one of these, that is tier-1 drift
(`docs/xfce-render-loop-handoff-20261224.md` §0.1): a second declaration of
something the library owns.

## What actually exists

| API | Where | Signature / shape |
|---|---|---|
| `pipeJsonRender(stream)` | `@json-render/core` (`store-utils-CGwRAVOR.d.ts:795`) | pipes an AI SDK UI message stream through the json-render transform; documented example is `createUIMessageStream({ execute: ({ writer }) => writer.merge(pipeJsonRender(result.toUIMessageStream())) })` (`:777-794`) |
| `SPEC_DATA_PART_TYPE` | `@json-render/core` (`:758`) | the literal `"data-spec"` |
| `SpecDataPart` | `@json-render/core` (`:766-775`) | `{type:"patch", patch}` · `{type:"flat", spec}` · `{type:"nested", spec}` |
| `createChatUI({api, onComplete?, onError?})` | `@json-render/svelte` (`streaming.svelte.d.ts:56-74`) | returns `{messages, isStreaming, error, send, clear}` |
| `createUIMessageStream({execute, …})` | `ai` (`index-eqhP8EHS.d.ts:7783`) | server-side stream producer |
| `UIMessageStreamWriter.write(part)` / `.merge(stream)` | `ai` (`:7739-7754`) | writes any `InferUIMessageChunk`, including custom `data-*` parts |
| `catalog.prompt({mode})` | `@json-render/core` (`index.d.ts:718-742`) | `mode: "standalone" \| "inline" \| "generate" \| "chat"`, plus `system`, `customRules`, `editModes`, `directives`; `"inline"` documents conversational-then-JSONL output |

## One-to-one against ours

| Concern | Theirs | Ours | Verdict |
|---|---|---|---|
| prompt / instruction | `catalog.prompt({mode:"inline"})` generates the catalog section, the inline JSONL rules and the no-code-fence rule (`index.d.ts:726-742`) | one free-hand string, now replaced by `LIBRARY_RENDER_PROMPT` + `RENDER_RULES` (`gateway_chat.rs:1217-1450`), plus a second string `SPEC_RETRY` (`:1224-1225`) for the shell-fence case | **different** — a restatement of a library artefact, so drift; ours also carries three things the library cannot know (admitted tool names, the ```` ```spec ```` fence convention, "a drawing without a tracked call cannot be displayed") |
| patching | `pipeJsonRender` splits text vs JSONL client-side and emits `data-spec` patches | `ui_render_stream::RenderCompiler` + `parse_patch` (`ui_render_stream.rs:1-60`), emitting `data-spec` from Rust (`container_ui_door.rs:1661`) | **hand-rolled, equivalent in intent, different in locus** — the header even says it is "the same split `@json-render/core`'s `createJsonRenderTransform` makes, done here" (`ui_render_stream.rs:5-8`). Justified: the producer is axum/Rust and the browser must render patches as they land |
| `data-spec` payload | `SpecDataPart` `{type:"patch", patch}` (`:766-769`) | `{"type":"data-spec","data":{"type":"patch","patch":…}}` (`container_ui_door.rs:1661`) | **same** — ours is byte-for-byte the documented patch variant, so the library's consumer would read our part unchanged |
| transport + client state | `createChatUI({api})` — one `api` string, `send(text)` | `DefaultChatTransport` + `door-chat-http.ts:62-77` (`prepareSendMessagesRequest` sends `{id, messages, mode, options}`, `credentials:"omit"`) + `render-stream.ts` | **different** — their wrapper has no per-turn `mode`, no options passthrough and no permission to change headers; ours needs all three |
| live state | any `data-*` part via `writer.write` (`ai:7739-7743`) | `data-state` frames with `plugin_id`/`object_path`/`change_type`/`schema_hash`/`catalog_hash`/`state_generation` (`container_ui_door.rs:1483-1498`) | **same mechanism, our payload** — the SDK supports custom parts by name, and the payload is the sealed contract's |

## What should change, and what must stay

**Replace** — the prompt. Take the catalog section and the inline rules from the
library's own `prompt({mode:"inline"})` output rather than restating them, and keep
only the three local additions above as `customRules`. Concretely: generate the
section from the sealed profile on the Rust side to the shape those options
document, so the hand-written text shrinks to the three rules plus their block.
`SPEC_RETRY` is ours and has no library equivalent — it stays, but it should not
also restate rules.

**Keep, declared** — the Rust compiler. It cannot be `pipeJsonRender` because the
producer is Rust and the receipt needs the patches server-side; what it must do is
match the library's documented behaviour so the two cannot diverge silently
(fence-less JSONL is accepted as patches too, no code-fence wrapping, one patch per
line). The day the producer moves into the SvelteKit route, `pipeJsonRender` becomes
the implementation and our compiler becomes the fallback for the receipt.

**Keep** — `data-spec` payload, transport, `data-state`. The first is already the
documented shape; the second carries `mode` and options per turn; the third carries
the sealed receipt fields (`schema_hash`, `catalog_hash`, `state_generation`) that no
generic part does.

**Keep, with a note** — not adopting `createChatUI`. It is a convenience wrapper for
one `api` and one `send(text)`; our turn needs mode, turn options, `credentials:
omit` and the retry/subscription logic in `session.ts`. Revisit only if the library
grows per-request hooks.

## [UNVERIFIED]

- Whether `catalog.prompt()` output is stable enough to diff in CI; the typings
  document the options but not the emitted text. **[UNVERIFIED]**
- Whether `createUIMessageStream`/`writer` could be used at all from the Rust door —
  they are TS objects; the wire shape is what we emit, so this only matters if a
  SvelteKit route ever produces the stream. **[UNVERIFIED]**
