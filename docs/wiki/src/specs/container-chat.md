# Requirements — Container chat

Spec `container-chat`, source `.kiro/specs/container-chat/` (design.md, requirements.md, tasks.md).

**Status:** draft, from the owner decisions of 2026-11-11. This spec authorizes no file move, no container start, and no deploy. The container repo and the 3tched base are mostly already deployed. Chat is the piece that changes.

## Introduction

Spec id: `container-chat`
Spec home: `/srv/git/odbus-verified/.kiro/specs/container-chat/`

The container repo is `/srv/git/3tched.com`. It owns all of chat, the range
of services, and it installs on top of base 3tched. It also owns threetched,
the upstream ZeroClaw binary. Chat runs inside the container. That is where
the gate passes. Host port 8080 must not pass.

The hackathon spec `.kiro/specs/identity-chat-interface/` is not this base.
Its host placement of Chat_Route is the old line.

## Requirements (5)

- Requirement 1: The container repo owns chat and installs on 3tched
- Requirement 2: threetched stays the binary
- Requirement 3: The gate passes inside the container
- Requirement 4: Rendering passes through the container
- Requirement 5: Shared surfaces at install and runtime

## Design sections

- Overview
- Backend, container UI service, and browser
- Architecture
- Components and interfaces
- Data models
- Error handling
- Testing strategy

## Tasks: 0 of 5 done

Open tasks (first line of each, up to 20):

- 1. Place the chat process inside the container
- 2. Install threetched on top of base 3tched
- 3. Deny host port 8080
- 4. Pass the render through the container
- 5. Keep the shared sockets on their owners

