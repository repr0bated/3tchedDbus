# Requirements — 3tchedFS and threetchedFS

Spec `3tchedfs-threetchedfs`, source `.kiro/specs/3tchedfs-threetchedfs/` (design.md, requirements.md, tasks.md).

**Status:** REQUIREMENTS APPROVED FOR DESIGN. This document still authorizes no implementation, seal, activation, grant change, or service restart.

## Introduction

Spec id: `3tchedfs-threetchedfs`
Continued from Grok session `01a1bcf4-6f0f-7680-b6d0-ca5a76110bf9` (model
`grok-4.7`). Original request: spec `3tched_fs` and `threetched_fs`, include
inode support, and review SHM for overlooked representation.

## Design sections

- Overview
- Architecture
- Components and Interfaces
- Data Models
- Error Handling
- Testing Strategy
- Out of scope

## Tasks: 0 of 12 done

Open tasks (first line of each, up to 20):

- 1.1 Add the surface flag to the mount command
- 1.2 Graft the binary surface only for `threetched`
- 2.1 Keep `_3tched_fs` as the filesystem contract
- 2.2 Remove the second filesystem contract from `fuse`
- 3.1 Hash surface plus path
- 3.2 Refresh without inode reuse
- 3.3 Leave the 256-slot table alone
- 4.1 Keep live and frozen reads apart
- 4.2 Keep non-files out of SHM
- 4.3 Close the overlooked SHM cases
- 5.1 Pass the flag from the host helper
- 6.1 Do not seal or activate

