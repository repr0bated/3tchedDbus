# Native CMS plugin

The CMS exposes owner-bound, schema-typed methods through the existing plugin
registry and runtime. It does not execute generated backend code, issue shell
commands, create a second permission store, or expose private state through the
public projection. No capability grants are installed by this change.

## Flow

1. `register_businesses`: batch-import candidate metadata and artifact references
   (no archive code is executed).
2. `list_businesses` / `get_business`: choose an industry blueprint.
3. `define_business`: supply the generated typed content definition, source
   digest, and candidate control references. The runtime validates field names,
   kinds, relations, choices and provenance shape. It does not certify compliance.
4. `review_business`: direct authenticated human review of that exact revision.
5. `create_site`: pin an approved blueprint revision. `get_site` provides the
   typed model for the existing UI generator to render; the generator does not
   create a parallel database or arbitrary executable storage queries.
6. `put_entry` → `submit_entry` → `review_entry` → `publish_entry`:
   every mutation returns a typed domain record with revision and request
   reference. Review and publication require direct authenticated human calls
   and the existing exact capability grants. Editing creates a new draft;
   readers see the last published version until a replacement is published or
   the entry is archived.
7. `get_published_entry` projects only the public fields of the published
   revision; file handles and references are private until an explicit disclosure
   projection is designed. This method does not publish to an external website.

## Storage and provenance

The plugin resolves the runtime-owned Cozo document store for the admitted
subsidiary/host. The identity and session genesis bind document keys and
envelopes; registry metadata is separate from each site's entry history.
Store writes are validated transactionally and return only after the existing
Cozo persistence barrier. Each document is limited to 8 MiB; each site allows
up to 4096 entries and each entry up to 128 immutable versions, with capacity
failures explicit. These bounds describe this first implementation, not a
scaling benchmark. File handle values are typed metadata, not file contents.

The request reference identifies an admitted operation and its journal request;
the existing runtime supplies canonical completed receipts. Candidate control
references are not an authority or proof of control satisfaction. Field
classification and normative grounding must use the authoritative compliance
corpus and the normal schema mapping/sealing workflow before production use.
No sealing, deployment, data seeding or grants changes are performed here.

## Verification

Run the targeted CMS test against persistent Cozo on a native GNU/Linux host.
It covers blueprint approval, invalid field type, revision conflicts, refusal
to publish unreviewed data, disclosure filtering, owner isolation, edit-after-
publish, reopen/readback and archival.
