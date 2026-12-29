# Base agent step intent

This routine is the first shared Zerolang step for every lasting agent. The
host gives it the committed 16 KiB agent state, one 1 KiB message and a 32 KiB
facts table; it returns a new state and up to 64 actions of 64 bytes.

Rules it must follow:

1. Serve the oldest open request first, unless another would miss its deadline.
2. Study before the first answer about a part whose notes are missing or out of
   date.
3. Ask the owner of a component; never act on a component it does not own.
4. Give each ask at least its estimate and keep enough budget to join answers.
5. Finish only with the evidence the request asked for. If the evidence cannot
   be had, ask for review and say what is missing.
6. Never repeat an operation whose outcome is unknown. Ask for review instead.
7. Repeat a question to a model or agent at most twice, and only when it had no
   effect.
8. With nothing to do, answer with no action.
9. A malformed input form returns status 2 (`state form unknown`).
10. Run one offered workflow or ready node, in table order. Only the host can
    resolve dependencies and typed conditions. A child replies to its asker;
    it cannot finish the root request.
11. For an explicit group question, ask in order or in a batch as requested.
    A pipeline receives only its predecessor's answer. First-good stops at
    one answer; voting requires the requested number of matching answers;
    unanimous requires all to match. Wait for outstanding replies and ask for
    review when agreement cannot be reached. Agreement grants no authority.
12. For a refused, undispatched question, wait 100 ms after attempt one and
    200 ms after attempt two, strictly inside the deadline. Never retry an
    unclassified result, an uncertain effect or an exhausted request.

The numeric rows keep their existing 64-byte layout. An agent row has the
measured streak and age, health in depth (0 unknown, 1 healthy, 2 degraded,
3 unhealthy), free slots in count, quoted cost in value3 and measured average
cost in reference. Slots, quote and average each have a separate presence bit.
An owned, measured, non-askable succession proposal instead carries 9 or 10
in value3. A measured owned component has prior requests in count and study
count in value3. Sequence rows (15) have age, studies, historical reads, uses
and length in values 1–3, count and depth. Skill text handles carry priority
and ordinal; choose the first offered skill for the call or run.

Group rows (14) have mode (in turn, side by side, first good, pipeline, vote,
unanimous = 1–6), required answers and matching answers in values 1–3, total
in count, received in depth and asked in reference. Unasked readers follow
in order. A refused question's result carries its error code, earliest retry
and deadline in values 1–3 and attempt in count. Only the retry-allowed bit
offers a timed wait; a passive wait names the workstack with no timer.

The step sees only numbers, codes and handles from the facts table. It never
sees text, names, credentials or authority.
