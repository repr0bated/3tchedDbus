# Requirements — 3tched core

Spec `3tched-core`, source `.kiro/specs/3tched-core/` (design.md, requirements.md, tasks.md).

**Status:** draft, from the owner decisions of 2026-11-11. This spec authorizes no build, no release, no file move, and no service change. 3tched is mostly already deployed. The work in this spec is the boundary, and the shared surfaces at install and at runtime.

## Introduction

Spec id: `3tched-core`
Spec home: `/srv/git/odbus-verified/.kiro/specs/3tched-core/`

3tched is our code. threetched is not. threetched is the upstream ZeroClaw
binary. The container repo (`/srv/git/3tched.com`) owns chat and installs
that binary on top of this base. The network owns identity transport only.
Those three stay separate repos. At runtime they call across.

## Requirements (4)

- Requirement 1: 3tched is our code and the base
- Requirement 2: The gate belongs to 3tched and passes in the container
- Requirement 3: The bridge includes 3tchedFS
- Requirement 4: Shared surfaces stay owned at install

## Design sections

- Overview
- Architecture
- Components and interfaces
- Data models
- Error handling
- Testing strategy

## Tasks: 0 of 4 done

Open tasks (first line of each, up to 20):

- 1. Fail a bridge build that has no 3tchedFS
- 2. Keep the gate on 3tched and deny host callers
- 3. Keep one shared plugins bus
- 4. Refuse ownership that belongs to the other two repos

