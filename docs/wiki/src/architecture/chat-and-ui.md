# Chat and UI

Sources: crate pages [op-chat-interface](../crates/op-chat-interface.md),
[op-chat-responder](../crates/op-chat-responder.md),
[ai-sdk](../crates/ai-sdk.md); `crates/op-grpc-bridge/src/{jev,exchange_point}.rs`;
`AGENTS.md` (UI stack rule, frontend, threetched, MCP exception).

## Chat route

- `op-chat-interface` holds `Chat_Route`. It runs headless
  (`chat-route --process-pending-turn`); the UI is the 3tched.com front end.
  The old `Tool_Registry` is retired.
- `op-chat-responder` relays wake-ups over MQTT (crate docs). Its runit service is in `deploy/runit/retired-services`.
- `ai-sdk` is a Rust port of the Vercel AI SDK v7 UI message stream.
- `exchange_point.rs` in the bridge is one of the entry points that goes
  through `Runtime::call`.

## JEV

JEV is the in-process judge (`crates/op-grpc-bridge/src/jev.rs`, with a `jev`
plugin in `op-plugins`). It admits or refuses each call: appropriate,
authorized, safe. JEV also owns model selection and worker routing for Cargo
work (owner, 2026-10-17).

## Providers and threetched

Chat reaches model providers through the `threetched` gateway, the
ZeroClaw-derived executable `/usr/bin/threetched`, as an ordinary `/ws/chat`
client. Our code reaches it only through the sealed `threetched` plugin. The
runit service `threetched` owns the pinned executable on loopback `8084`. The
source pin is `vendor/threetched/source.pin`.

## UI stack rule

Owner, 2026-10-11: interfaces are built only with Svelte/SvelteKit, Vite and
json-render's Svelte renderer. Every visible element must be declared in the
active catalog and implemented in its registry. No React, JSX or Next.js.

- The production UI repository is `/srv/git/3tched.com`.
- Golden's default GUI is the vendored pop-art canvas at `vendor/kiroween-ui/`
  (owner, 2026-11-29); `GOLDEN_UI_SOURCE=3tched.com` builds the external
  checkout instead.
- `op-web` serves the deployed static files at `/usr/local/share/op-dbus/dashboard/`.
  It does not embed the UI.
- The UI talks only to the `:8090` door through `PluginService/CallMethod`.
- There is no pairing. Pairing codes, `crates/op-web/ui/` and `zeroclaw-gui`
  are deleted.

## Kiroween work

The Kiroween chat work (streaming through 3tchedFS to SSE, the picker fix) was
done in the separate subsidiary repository. The owner said on 2026-12-09 that
nothing from Kiroween is established. This book does not describe it as
working. See [unconfirmed](../unconfirmed.md).
