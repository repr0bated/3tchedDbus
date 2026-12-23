# Direct schema field routing and CMS redaction demonstration

Status: source-only candidate, not compiled, sealed, deployed, or tested. All
examples below are synthetic; no compliance certification or live route
activation is claimed.

## One source of truth

Each tag is the exact classified canonical schema field occurrence
(`plugin_id`, catalog and schema identity, root-qualified JSON pointer).
A grouped source classification is expanded into its actual occurrence
paths, never treated as one abstract method tag. `ResolvedOperationRef`
carries the field paths read from the sealed catalog for the requested
method's input, result, and explicitly associated state writes. Its
per-evaluation facts are reconstructed directly from `PluginSchema.field_classifications`
and cannot be supplied over the wire or restored as authority from a
saved decision. A field constraint can select an exact plugin/path or
fields with a particular reviewed sensitivity classification.

Both existing bridge catalog resolvers populate the same direct field tag
mechanism. The existing deterministic gate evaluates all matching field
constraints alongside existing method-denial, capability and owner-policy
checks. Existing numeric registry policies are retained for compatibility,
not required to duplicate field tags. Reviewed source classifications never
grant capabilities. Missing, unresolved or uncovered sensitive outbound
field evidence holds egress. The gate is intentionally conservative about
the whole operation schema; narrowing it safely requires a content-bound
outbound projection.

## CMS GUI demonstration (after a business-specific schema is generated)

Use the existing 3tched Svelte/control-plane UI generator and native CMS
plugin rather than a separate React or static demo. The example is a
fictional property-maintenance service request:

| Field | Synthetic private view | Published view | Intended tag |
| --- | --- | --- | --- |
| request_id | SR-DEMO-001 | SR-DEMO-001 | identifier, subject to policy |
| summary | Replace leaking outdoor faucet | Replace leaking outdoor faucet | reviewed public text |
| customer_email | alex@example.invalid | omitted | direct PII |
| unit_access_note | Synthetic access instructions | omitted | restricted |
| internal_estimate | 125.00 | omitted | proprietary IP |

Create and review the business blueprint, create the site, insert one
record, submit/review/publish it using the CMS's typed methods. Its
`get_entry` read is owner-bound and returns private fields. The existing
`get_published_entry` implementation filters field assignments against
`FieldDefinition.visibility == Public` and omits the other fields.
Use separate permitted private and public/read-published identities.
Show the two views alongside the schema field tags and the method receipt,
not a display-only mask. Verify absence in the actual published response.

The generic CMS plugin carries dynamically defined field assignments,
not an independently sealed business-specific customer_email property.
The generated business schema must define those exact fields, classify
them, and bind the reviewed visibility/projection to the sealed field paths.
Do not claim the generic plugin's classification of FieldAssignment.value
proves the sensitivity of every generated business's field.

For the route example, use the same field tags and synthetic destination:
a constraint selecting the generated customer_email path or DirectPii
classification is LocalOnly. The existing gate should deny egress of the
unredacted field, while holding any route with missing authoritative
mapping or content evidence. A genuinely authorized separate projection can
only be sent through an explicitly granted destination route. The OpenFlow
flow should identify the isolated admitted identity/connection, not a name,
email address, or other field value. An OVS register/cookie is not an
application-data classifier, and a multiplexed connection cannot safely
distinguish differently classified requests without transport separation.

## Completion boundary

No forwarding activation: the current registry deliberately refuses an
OpenFlow binding without authoritative identity-to-traffic mapping, and
runtime policy authoring deliberately rejects caller-authored canonical
mapping provenance/egress evidence. The current decision surface is shadow
only. Preserve those fences; complete the content-bound egress projection
and operation-to-traffic binding before advancing from a shadow decision
to a real flow mutation and readback receipt.

The new routing_decision and schema_tag_registry schema shapes change
their existing source-owned classification contract pins. Use the existing
incremental classifier mechanism against the actual resealed schema shapes,
review only affected/new field groups, and refresh only changed field blob
vectors. Do not replace any prior classification or bypass the stale
contract hash fence. No new paid classification or vectorization was
started here.

Deferred idle checks: compile affected crates, run the direct schema field
fixtures and existing routing decision/registry suites, reseal and validate
the changed schemas, verify the generated CMS private and public payloads,
then verify actual isolated OVS route readback after owner-authorized
deployment. Until then label the tag route as shadow and redaction as
source-supported but unexecuted.

