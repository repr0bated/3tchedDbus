#!/bin/sh
# SessionStart hook: reconcile off-policy local branches, then tell the agent what remains.
# Local branches are archived as tags before deletion. Worktrees and remote branches are never touched.
# The policy script and hooks are taken from the main repository, because older branches may lack them.
root=$(git rev-parse --show-toplevel 2>/dev/null) || exit 0
main_repo=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")
cd "$root" || exit 0
git config core.hooksPath "$main_repo/.githooks" 2>/dev/null || true
report=$("$main_repo/scripts/branch-policy.sh" --apply 2>&1 || true)
msg="3tchedDbus: everyday work on dev; main for releases; event for hackathons; feature only for one owner-approved LLM session via scripts/feature-session.sh. Agents must not approve themselves. This session ran branch reconciliation:
$(printf '%s\n' "$report" | sed 's/^/  /')
Stop on a violation. Preserve all worktrees. Remote branch deletion needs owner approval."
jq -n --arg m "$msg" '{hookSpecificOutput: {hookEventName: "SessionStart", additionalContext: $m}}'
