# Requirements — Release overlays mounted at host target directories

Spec `release-overlay-target-rotation`, source `.kiro/specs/release-overlay-target-rotation/` (design.md, requirements.md, tasks.md).

## Design sections

- Overview
- Current behavior being replaced
- [A] Targets and path contracts
- [B] Layers and mount API (R2, R3)
- [C] Switch mechanisms (R4, R7)
- [D] Two-slot reuse safety (R6)
- [E] Inventory and restart policy (R8)
- [F] Boot (R9)
- [G] First activation (R10)
- [H] Guard and pinned files (R11)
- [I] D9 — storage locations (prerequisite, proposal)
- Verification
- Open decisions

## Tasks: 0 of 33 done

Open tasks (first line of each, up to 20):

- 0.1 Establish eligible source provenance; rebuild only an eligible baseline
- 0.2 Read-only inventory of live bindings, mounts and preservation parents
- 0.3 Read-only guard, trust and module facts
- 0.4 Classify the unresolved rows and the include questions
- 0.5 Evidence for D9
- 1.1 Owner gate: fixture-only overlay module load (O6)
- 1.2 Layer form and options
- 1.3 Beneath placement and post-placement topology
- 1.4 Counterexamples (a) and (b)
- 1.5 Identity across slots
- 1.6 Holder visibility and pre-delete slot-reuse enforcement
- 1.7 100-rotation primitive soak
- 1.8 Straddling-open test at primitive level
- 2.1 Collector and inventory contract
- 2.2 Golden preparation
- 2.3 Layer and target construction
- 2.4 Transaction lock, durable intent and reconciliation
- 2.5 Switch, revert and rollback
- 2.6 Two-slot reuse gate
- 2.7 Boot, readiness, first activation

