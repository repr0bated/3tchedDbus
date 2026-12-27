# Capability map — Unified authorization — V1

Phase 0 approved. Each module has a matching section in [requirements.md](requirements.md).

| Module ID | Responsibility | Depends on |
|---|---|---|
| `schema-policy` | Declare capabilities, purposes and protected actions in sealed plugin schemas. | — |
| `grant-materialization` | Publish existing grant assignments byte-for-byte, with readiness tied to the current source. | `schema-policy` |
| `runtime-authorization` | Make one bridge decision from live identity, current grants and sealed policy. | `grant-materialization` |
| `protected-approval` | Verify each human's own password via PAM. Require two distinct authorized humans for a human ROOT action, single use and native polkit interoperability without parallel policy. | `runtime-authorization` |
| `grant-administration` | Let authorized SUPERADMIN humans edit direct assignments without changing Malkovich's sole standing ROOT role (OD-119). | `protected-approval` |
| `admin-surface` | Explain effective access and edits by schema-declared purpose. | `grant-administration` |

Build order: schema-policy → grant-materialization → runtime-authorization → protected-approval → grant-administration → admin-surface.
