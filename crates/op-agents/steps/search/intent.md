# Search step intent

This routine chooses where the search agent looks. It takes the same buffers as
the base step: the committed 16 KiB state, one 1 KiB message and the 32 KiB
facts table. It returns a new state and up to three `call` actions.

The host writes one `operation` row per source:

| Field | Meaning |
|---|---|
| flags | `allowed` when the caller may read the source; `requested` when it is empty, failing or must not be offered again |
| value 1 | Fit of the question to the source, 0 to 1,000,000 |
| value 2 | Not zero when the question names something only this source knows |
| count | Not zero when the source was already asked in this search |

Rules it must follow:

1. Choose only among allowed sources that were not asked yet.
2. An exact match goes before every fit.
3. Without a clear winner, choose the sources whose fit is within 100,000 of the
   best one, best first, up to three. Equal sources keep the order they came in.
4. With no source to ask, answer with a review and the code for missing
   evidence. The host never chooses instead.
5. When the results hold the evidence the request asked for, finish.
6. A malformed input form returns status 2 (`state form unknown`).

The step sees only numbers and handles. It never sees the question, the text of
a hit, names, credentials or authority.
