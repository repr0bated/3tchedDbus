# ai-sdk

> Rust port of the Vercel AI SDK (`ai` v7) UI message stream: UIMessageChunk wire types, a stream writer, and the reader that folds chunks into a UIMessage.

| | |
|---|---|
| Path | `crates/ai-sdk` |
| Package | `ai-sdk` |
| Workspace member | yes |
| Source lines | 1711 |
| Entry | `crates/ai-sdk/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Rust port of the Vercel AI SDK (`ai` v7) UI message stream.

Ported from `vercel/ai` 7.0.179, `packages/ai/src/ui-message-stream/` and
`packages/ai/src/ui/` (`ui-message-chunks.ts`, `ui-messages.ts`,
`process-ui-message-stream.ts`, `create-ui-message-stream.ts`). The wire format is the
TypeScript one, unchanged, so a Rust server and the `@ai-sdk/svelte` `Chat` client exchange the
same `UIMessageChunk`s:

- [`chunk`]: every chunk type, serialized exactly as the TypeScript client expects;
- [`writer`]: produce a stream (`createUIMessageStream`'s writer);
- [`reader`]: fold a stream into the [`UIMessage`] it builds (`processUIMessageStream`);
- [`sse`]: the SSE framing of `JsonToSseTransformStream` and its headers.

## Top-level modules (6)

`chunk`, `message`, `reader`, `sse`, `tests`, `writer`

## Used by

- [op-chat-interface](op-chat-interface.md)
- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`ai_sdk` rustdoc](../api/ai_sdk/index.html).
The link works only after that build; `cargo doc` is not run by default.

