# Automated system graph refresh as the control-plane chatbot — V1

Spec `system-graph-refresh`, source `.kiro/specs/system-graph-refresh/` (design.md, requirements.md, tasks.md).

**Status:** ACCEPTED (owner, 2026-12-06).

## Introduction

The Cozo system graph (`cozo.*_system_graph`, relations
`system_graph_{nodes,edges,state}`) is refreshed only when someone calls
`cozo.refresh_system_graph` by hand, so it goes stale. Owner (2026-12-06):
"need to get the graph to be automated, should be control plane chatbot
identity".

What a refresh captures today (`system_graph_dispatch.rs`,
`system_graph_projection.rs`): the manifest-pinned sealed catalog plus
committed public SHM state, projected into nodes and edges. No host scan, no
private state, no caller-supplied topology.

## Requirements (4)

- Requirement 1: Pushed by the change, no watchers
- Requirement 2: Runs as the chatbot identity
- Requirement 3: Revisions and failures
- Requirement 4: Visible and controllable

## Design sections

- D1. Push points (no watchers)
- D2. Call
- D3. Status
- Files
- Grants

## Tasks: 1 of 4 done

Open tasks (first line of each, up to 20):

- 1. (moved to the release step: `/dev/shm/opdbus/capability-grants.json` is root-only and the chatbot mount is closed to `jeremy`) Check the chatbot's grants for ...
- 3. Release with `zeroclaw-gateway-chat` task 13 (or its own normal
- 4. Then run `zeroclaw-gateway-chat` task 11a against the fresh graph.

