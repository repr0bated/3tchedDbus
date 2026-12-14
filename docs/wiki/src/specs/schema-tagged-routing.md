# Schema-tagged routing — requirements (first pass)

Spec `schema-tagged-routing`, source `.kiro/specs/schema-tagged-routing/` (design.md, requirements.md, tasks.md).

**Status:** **draft / proposal**. This document turns `docs/schema-tagged-routing-whitepaper.md` (concept draft, 2026-09-30) into numbered, testable requirements. It describes a *proposed* planning and accountability layer over existing OP-DBUS contracts. Nothing here claims a deployed policy engine, an installed local classifier, a new capability grant, or active network enforcement.

## Introduction

Related: OD-100 (model selection), OD-108 (threetched lookup surface / catalog
model authority), OD-91/OD-93 (private digests, catalog fields, pre-dispatch
`evaluate_mutation`), OD-62 (EMQX knowledge delivery). Canonical task board is
`WISHLIST.md`; this spec does **not** replace it. Promote any actionable item
here into `WISHLIST.md` as an `OD-##` and link it back.

The whitepaper's September observations were re-verified against current source
on this branch; see `design.md` §1 for the file/line map and the few
corrections (lungs socket location/path, `ChatMode` location, xray
restart/trace retirement). Where this spec says "existing," it means verified in
current source; where it says "proposed," no such method/field exists yet.

2026-10-12 field-contract review: three read-only batches of five plugins inform
R1.1–R1.8 and design §2c. These are source findings, not completed field
migrations or proof of effective runtime coverage. The owner requests that
workers report concrete cases to the contract owner before applying shared
classification rules across more plugins.

---

## Design sections

- 1. Current implementation map (verified)
- 2. Proposed plugin ownership (all **proposed**)
- 2a. Policy contract and enforcement point (proposed)
- 3. Proposed typed contracts (illustrative, **proposed**)
- 4. Decision flow (proposed)
- 5. Storage (proposed)
- 6. Integration points (existing surfaces to reuse)
- 7. Defined behavior for edge cases (R10 detail)
- 8. Assumptions and unresolved decisions

