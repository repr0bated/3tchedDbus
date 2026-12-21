---
name: forma
description: Maintain Forma design advice for ordinary 3tched AI SDK chatbot views. Use when reviewing layout reasoning, accessibility or component choices in the chat bridge. Exclude UI Generator, application generation and the retired dashboard.
---

# Forma for chatbot views

Start with the admitted mode in `crates/op-grpc-bridge/src/gateway_chat.rs`.
Keep `ui_render`, application generation and other non-SDK exchanges excluded.
An agent can serve several modes. Keep shared prompts, resources and tools
free of mode-specific instructions.

## Review the rules

Install `@foysalzihak/forma-cli@1.1.0` globally with npm and run `forma doctor`.
Read the selected rules from the installed package with the first command.
The second runs Forma's local search against all 161 reasoning rules.
Use design terms only. Keep chat content and credentials out of CLI arguments.

```sh
sh .agents/skills/forma/scripts/rules.sh
sh .agents/skills/forma/scripts/rules.sh 'Chat Messaging'
```

Apply [rules 18 and 92](https://github.com/fzihak/forma/blob/v1.1.0/src/knowledge/reasoning_rules.json)
to the conversation. Keep feedback prompt, respect context and avoid heavy
controls. Rule 18 repeats the key `must_have`. Read both values from its
original string. For data displays consult patterns 1 and 2, the Data Table,
Badge and Progress Bar guides, and the accessibility and empty-state guidance.
Map useful ideas to supported catalog names and props. Discard suggestions
that would require untracked facts, unsupported components or new actions.

## Update the chat bridge

Edit the short, reviewed `crates/op-grpc-bridge/src/gateway_chat/forma-chat.md`.
The bridge embeds it at build time. Keep the existing JSON result first.
`identity_mcp.rs` adds advice once on a successful tracked rendering tool call.
`gateway_chat/forma.rs` ties it to a single active exchange and operation.
Overlapping exchanges sharing an alias receive no new advice.

Preserve JEV admission, tracked results, the sealed validator, the user's
message and the AI SDK patch stream. Keep CLI execution outside the request
path. Use the 3tched.com skill for token export, audits and healing previews.
