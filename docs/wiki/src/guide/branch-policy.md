# Branches and commits

Source: `AGENTS.md`, "3tchedDbus branch policy (owner, 2026-12-14)" and
"Conventional commits".

## Four branches, no others

| Branch | Role |
| --- | --- |
| `main` | The authoritative release line. The `golden-459` tag stays pinned to the original release. |
| `dev` | The default checkout for everyday development and integration. |
| `event` | Hackathons only. No per-event branches. |
| `feature` | Isolated feature work or debugging. The owner approves each session. One agent at a time; no parallel or delegated work there. |

The old repository's Kiroween branch names and rulesets do not apply here.

## The feature branch

The owner launches `scripts/feature-session.sh AGENT [ARG ...]` from `dev` and
confirms the prompt personally. Agents never approve themselves. The session
runs in the sibling `3tchedDbus-feature` worktree, so `dev` stays available.
Exiting the foreground agent releases the reservation. Do not check out
`feature` directly or reuse a previous approval.

## Checks and hooks

- Run `scripts/branch-policy.sh` before starting work. If it reports a
  violation, stop and report it. A clean run prints
  `branch policy: OK (only main dev event feature)`.
- `scripts/branch-policy.sh --apply` archives an off-policy local branch as
  `archive/<branch>`, detaches any worktree using it and deletes the branch. It
  never removes a worktree.
- Deleting a remote branch needs explicit owner approval.
- `.githooks/` refuses commits and pushes to other branches. Set it in every
  clone: `git config core.hooksPath .githooks`.

## Commits and pushes

- Commit each completed task separately, on the permitted branch, with only
  that task's changes.
- Use conventional commits: `feat`, `fix`, `docs` and so on, scoped by crate,
  with `!` for breaking changes, for example `feat(op-plugins)!:`.
- **Push only when explicitly requested.** Push permission is always separate
  from commit permission.
- Use the local repository, not GitHub (owner rule).

## Working with other agents

Claude, Codex, Grok and other agents share `HANDOFF.md`. Read it after
`AGENTS.md`, claim your task in its *Active work* table before changing
anything, and add a dated *Handoff* entry before you stop. Append observations
to `SIGNALS.md`; `WISHLIST.md` is the task board.
