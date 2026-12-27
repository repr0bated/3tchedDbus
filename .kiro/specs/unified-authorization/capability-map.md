# Capability map — Unified authorization — V1

Phase 0 approved. Each module has a matching section in [requirements.md](requirements.md).

| Module ID | Responsibility | Depends on |
|---|---|---|
| `schema-policy` | Declare capabilities, purposes and protected actions in sealed plugin schemas. | — |
| `grant-materialization` | Publish existing grant assignments byte-for-byte, with readiness tied to the current source. | `schema-policy` |
| `runtime-authorization` | Make one bridge decision from live identity, current grants and sealed policy. | `grant-materialization` |
| `protected-approval` | Require single-use PAM step-up; interoperate with native polkit without a second application policy. | `runtime-authorization` |
| `grant-administration` | Let authorized ROOT or SUPERADMIN humans safely edit direct assignments. | `protected-approval` |
| `admin-surface` | Explain effective access and edits by schema-declared purpose. | `grant-administration` |

Build order: schema-policy → grant-materialization → runtime-authorization → protected-approval → grant-administration → admin-surface.
