# Chat Canvas UI

Spec `chat-canvas-ui`, source `.kiro/specs/chat-canvas-ui/` (current-design.md, design.md, PROVENANCE.md, records, requirements.md, tasks.md).

## Introduction

The UI is the chatbot: the identity's display window, and nothing is exposed to the human until the chatbot renders it. It runs in the container and is passed through to the user's browser. The chatbot is the canvas: a fixed chat shell plus whatever views the user asks for, rendered from the schema the identity is granted. The backend stays in 3tched (`odbus-verified`). The UI only sets the chat mode and model, reads the granted schema from its FUSE mount, and makes every call through call files. The host decides all grants and capabilities.

This UI is built in this repository first and will move to its own repository later. It must stay mergeable into 3tched.

Backend contracts this spec relies on, not copied here (single source): `odbus-verified/.kiro/specs/identity-chat-interface` (chat turns, identity, exchange point Requirement 34), the sealed `chat_response`, `project`, `json_render`, `schema_renderer` and `identity_sled` plugins, and the execution tracker. Design notes: `docs/design-embodiment.md`, `docs/wiki/chat-trace.md`, `docs/wiki/sdk-components.md`, `docs/wiki/exchange-point-and-schema-feed.md`.

## Requirements (14)

- Requirement 1: First person
- Requirement 2: Rendered by the chatbot, present but not runnable
- Requirement 3: Shell
- Requirement 3a: Surfaces as a pre-catalog
- Requirement 4: Mode and model
- Requirement 5: Chat turns
- Requirement 6: Canvas rendering
- Requirement 6a: Actions
- Requirement 6b: One feed per plugin
- Requirement 6c: Accountability view
- Requirement 7: Missing components
- Requirement 8: Look and feel
- Requirement 9: Stack and portability
- Requirement 10: Carried over from identity-chat-interface

## Design sections

- Overview
- Components
- Data
- Correctness properties
- Error handling
- Testing
- Decisions and open items

## Tasks: 7 of 11 done

Open tasks (first line of each, up to 20):

- 7. Canvas
- 8. Integration check against the live door (after the golden build is live)
- 9. Deploy the build to `CHAT_UI_DIR` — **requires owner approval**
- 11. Accountability view (Requirement 6c)

