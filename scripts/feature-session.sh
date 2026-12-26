#!/usr/bin/env bash
# Run one owner-approved agent in the feature worktree. The parent owns the
# lock; a daemon left behind by the command must not keep the reservation.
set -euo pipefail
common=$(git rev-parse --path-format=absolute --git-common-dir)
lock=$common/feature-session.lock
repo=$(dirname "$common")

if [[ ${1:-} == --check ]]; then
    # Bash keeps the executing launcher open on fd 255. Linux reports locks
    # owned by the open file description in /proc/PID/fdinfo for that fd.
    holder=${THREETCHED_FEATURE_OWNER:-}
    if [[ $holder =~ ^[1-9][0-9]*$ &&
          /proc/$holder/exe -ef /proc/$$/exe &&
          /proc/$holder/fd/255 -ef $repo/scripts/feature-session.sh &&
          /proc/$holder/fd/9 -ef $lock ]] &&
       awk '$1 == "lock:" && $3 == "FLOCK" && $4 == "ADVISORY" &&
            $5 == "WRITE" && $8 == "0" && $9 == "EOF" { held = 1 }
            END { exit !held }' "/proc/$holder/fdinfo/9"; then
        parent=$PPID
        while (( parent > 1 )); do
            if [[ $parent == "$holder" ]]; then exit 0; fi
            parent=$(awk '/^PPid:/ {print $2}' "/proc/$parent/status")
        done
    fi
    echo 'feature requires the owner-approved scripts/feature-session.sh session' >&2
    exit 1
fi

if (( $# == 0 )); then
    echo 'usage: scripts/feature-session.sh AGENT [ARG ...]' >&2
    exit 2
fi
exec 9>>"$lock"
flock -n 9 || { echo 'feature is reserved by another session' >&2; exit 1; }
printf 'Owner: approve exclusive feature access for %q? Type approve: ' "$1" >/dev/tty
IFS= read -r answer </dev/tty
[[ $answer == approve ]] || { echo 'feature session not approved' >&2; exit 1; }
export THREETCHED_FEATURE_OWNER=$$
worktree=$repo-feature
if [[ ! -e $worktree && ! -L $worktree ]]; then
    git -C "$repo" worktree add "$worktree" feature
fi
cd "$worktree"
[[ $(git rev-parse --path-format=absolute --git-common-dir) == "$common" &&
   $(git symbolic-ref --quiet HEAD) == refs/heads/feature ]] || {
    echo 'Expected the isolated feature worktree; refusing to switch or overwrite it.' >&2
    exit 1
}
# Keep the owner process (and only it) alive for the command's lifetime.
status=0
"$@" 9>&- || status=$?
exit "$status"
