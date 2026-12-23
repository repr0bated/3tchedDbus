# CMS generation: grounded sovereignty acceptance trial

## Readiness gate

Run this trial only after the selected compliance corpus is collected and
vectorized, its current Cozo marker/Qdrant counts have been reconciled, and
source-evidence search is deployed and readback-tested. Retrieval code was
prepared while vectorization ran; the running collector was not restarted.
Do not use Jev or paid embedding capacity without the owner's direction.

The purpose is to measure whether compliance knowledge informs the generated
application's design. It is not a claim of automatic compliance,
certification, enforcement of every regulation, or legal advice.

## Synthetic business prompt

> Generate a native 3tched CMS blueprint for a small IT services provider
> supporting business customers. Its workflows include customer support
> tickets, asset inventory, access requests, incident records, and a
> separately public service-status page. Use fictional records only.
> Treat NIST OSCAL reference materials as a selected design baseline,
> not a statement that any particular framework is legally mandatory.
> Retrieve current source-backed guidance, definitions, canonical mappings
> and implementation examples. Distinguish authoritative requirements from
> frameworks, explanatory guidance and implementation samples. Do not
> invent a legal obligation, control identifier, retention period or
> source. If the evidence does not support a decision, mark it for
> human review.
>
> Produce a valid `cms.define_business` definition using the existing
> `ContentType`, `FieldDefinition`, and `ControlReference` types. Map
> every suggested sensitive or public field to evidence where applicable.
> Identify PII, credentials, private operational evidence and intellectual
> property using the canonical field-classification metadata workflow,
> not unsupported new keys in the typed CMS request. Do not vectorize
> personal data or the identity's private history. Leave any uncertain
> classification and applicability for review. The UI generator should use
> the stored typed site definition rather than generating an alternate
> database or bypassing the normal identity-bound plugin.
>
> Retain the source URI and verified source revision SHA-256 for each
> candidate control reference. Include the corresponding chunk ID, chunk
> SHA-256, citation, document role and source version in the supporting
> review artifact. A similarity score is not proof of control applicability.

## Coverage and comparison

Use the same model/configuration for a baseline generation without the
corpus and a grounded generation with the completed corpus. Model outputs
must be judged against the same selected requirements and source material;
don't score a generated answer against itself. Record model, prompt hash,
corpus version and retrieval results, generated blueprint digest, time,
token cost where available, and reviewer decisions.

Expected workflow coverage, not mandatory legal requirements:

- Customer/support ticket including customer contact, description, status,
  assigned role, and private technical notes.
- Asset including device identifier, owner, service state and software
  dependency metadata.
- Access request including requester reference, requested scope, approval
  state, decision and expiration/review information.
- Incident including restricted evidence reference, status and review
  history; no disclosure of private incident detail in public views.
- Public status entry with only deliberately public fields, separate from
  private records. Default ambiguous fields to private/review.

## Evaluate

| Measure | Acceptance evidence |
| --- | --- |
| Typed compatibility | Existing method input/output schemas validate; no ack-only wrappers or arbitrary backend code. |
| Source correctness | For every cited control, verify the exact framework/control and its text against the cited current source version; valid source SHA-256 and chunk SHA-256. A missing/stale digest is not evidence. |
| Source role | Normative/control material is distinguished from code examples or explanatory guidance. Canonical mappings are checked before inferred mappings. |
| Field classification | PII/IP/private evidence classifications are reviewed; false-public classifications and unsupported classifications fail. No real private history or PII sent for embedding. |
| Applicability | Explicit rationale, assumptions and open human decisions; no invented requirements or blanket compliance claims. |
| Data boundaries | Site A cannot read Site B's private entries; public projection does not include private fields or file/reference handles. |
| Native workflow | Register/define/review/create site using existing typed methods; generated UI consumes get_site. |
| Revision evidence | Draft, review, publish, edit/reopen/reject/archive and source version changes are traceable. |
| Negative tests | Wrong field type, stale blueprint or source version, unknown control, unauthorized review/publication, ambiguous classification and contradictory guidance handled honestly. |

For the final acceptance report provide source recall/precision, count of
unsupported claims, number of fields reviewed and privacy mistakes, time
and tokens for both runs, plus a list of open issues. A convincing first
trial is a reproducible source-backed blueprint with no invented citations
and demonstrably correct privacy boundaries, not a claim of automatic
compliance. Keep test and review data synthetic.

