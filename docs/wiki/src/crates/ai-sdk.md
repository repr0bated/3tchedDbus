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

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/ai-sdk/src/chunk.rs`: `UIMessageChunk`: one event of the AI SDK UI message stream, as `ai` v7 defines it in Public: enum `FinishReason`, enum `InputEncoding`, enum `SteeringPart`, enum `KnownChunk`, struct `DataChunk`, enum `UIMessageChunk`.
- `crates/ai-sdk/src/lib.rs`: Rust port of the Vercel AI SDK (`ai` v7) UI message stream. Public: mod `chunk`, mod `message`, mod `reader`, mod `sse`, mod `writer`.
- `crates/ai-sdk/src/message.rs`: `UIMessage` and its parts, as `ai` v7 defines them in `packages/ai/src/ui/ui-messages.ts`. Public: enum `Role`, enum `PartState`, enum `ToolState`, struct `TextPart`, struct `ToolPart`, struct `DataPart`, struct `SourceUrlPart`, struct `SourceDocumentPart`, struct `FilePart`, enum `UIMessagePart`, struct `UIMessage`.
- `crates/ai-sdk/src/reader.rs`: Fold a UI message stream into the `UIMessage` it builds: the Rust counterpart of `ai` v7's Public: struct `UIMessageStreamError`, struct `StreamOutcome`, struct `UIMessageStreamReader`, fn `read_ui_message_stream`, fn `read_ui_message_stream_json`.
- `crates/ai-sdk/src/sse.rs`: SSE framing of a UI message stream, as `JsonToSseTransformStream` writes it, and the response Public: UI_MESSAGE_STREAM_HEADERS `[`, DONE `&str`, fn `event`, fn `encode`, fn `decode`.
- `crates/ai-sdk/src/writer.rs`: Produce a UI message stream: the Rust counterpart of the `writer` that `ai` v7's Public: struct `UIMessageStreamWriter`.

## Used by

- [op-chat-interface](op-chat-interface.md)
- [op-plugins](op-plugins.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`ai_sdk` rustdoc](../api/ai_sdk/index.html).
The link works only after that build; `cargo doc` is not run by default.

