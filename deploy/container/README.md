# Container chat payload staging

`stage-chat-payload.sh` installs a prebuilt `chat-route` ELF and browser
`dist/` into an offline container snapshot root. It does not compile, start
services, or edit grants.

```sh
cargo build --release -p op-chat-interface --bin chat-route
# from 3tched.com GUI repo, after npm run build:
sh deploy/container/stage-chat-payload.sh SNAPSHOT_ROOT \
  target/release/chat-route /path/to/3tched.com/dist
```

This is a legacy offline snapshot tool, not a Golden release step. Golden
ships the container SPA and streams through `chat_sdk.Turn` without this
guest runner or its host relay.
