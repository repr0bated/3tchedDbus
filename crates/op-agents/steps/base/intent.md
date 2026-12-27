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

The step sees only numbers, codes and handles from the facts table. It never
sees text, names, credentials or authority.
