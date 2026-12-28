#!/bin/sh
# scripts/docs-refresh.sh — keep the wiki, the crate graph and the changelog
# current after every commit on dev (owner, 2026-12-14: "it needs to be automatically
# updated if any revisions are made"; "anything that's changed needs to be
# updated in the graph. If there's no graph, none needs to be generated").
#
# Run by .githooks/post-commit in the background, so a commit never waits:
#   scripts/docs-refresh.sh --spawn        # from the hook: detach and return
#   scripts/docs-refresh.sh COMMIT         # the worker (one at a time)
#
# For the commit's changed paths it:
#   1. regenerates the book's generated pages (docs/wiki/gen.sh) when crates,
#      Cargo manifests, .kiro/specs, root documents or the generator changed;
#   2. regenerates the crate graph (scripts/crate-graph.sh) when crates,
#      Cargo manifests, deploy/runit or the graph script changed, and only if
#      docs/crate-graph/crate-graph.json already exists;
#   3. adds the commit to the generated half of CHANGELOG.md
#      (scripts/changelog.sh), whatever it changed;
#   4. records any changed generated files as one follow-up commit
#      "docs(wiki): refresh generated pages for <sha>" on dev, built from a
#      detached worktree and fast-forwarded onto dev when Git can preserve
#      the developer's index and working files;
#   5. rebuilds the HTML book (mdbook build) into docs/wiki/build/ (ignored).
# Log: .git/docs-refresh.log. Off switch: DOCS_REFRESH=0 in the environment.
#
# Scope: this is the repository's file graph. The live Cozo system graph
# (cozo.*_system_graph) is refreshed by the bridge as Malkovich, the
# configured control-plane identity resolved from its committed binding
# (.kiro/specs/system-graph-refresh); a git hook runs as the host user and
# must not call sealed methods, so it never touches Cozo.
set -eu
[ "${DOCS_REFRESH:-1}" = 0 ] && exit 0
REPO=$(git rev-parse --show-toplevel)
GITDIR=$(git rev-parse --absolute-git-dir)
LOG="$GITDIR/docs-refresh.log"

if [ "${1:-}" = --spawn ]; then
    branch=$(git symbolic-ref --quiet --short HEAD || true)
    [ "$branch" = dev ] || exit 0
    sha=$(git rev-parse HEAD)
    if command -v setsid >/dev/null 2>&1; then
        setsid nohup sh "$REPO/scripts/docs-refresh.sh" "$sha" >>"$LOG" 2>&1 </dev/null &
    else
        nohup sh "$REPO/scripts/docs-refresh.sh" "$sha" >>"$LOG" 2>&1 </dev/null &
    fi
    exit 0
fi

sha=${1:?usage: docs-refresh.sh --spawn | COMMIT}
cd "$REPO"
# Hooks can receive a temporary GIT_INDEX_FILE (e.g. git commit --only).
# Let every Git command resolve the index for its own working directory.
unset $(git rev-parse --local-env-vars)
# One worker at a time; a later commit waits for the earlier refresh.
exec 9>"$GITDIR/docs-refresh.lock"
flock 9
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
short=$(git rev-parse --short "$sha")
echo "$(ts) start $short"

changed=$(git diff-tree --no-commit-id --name-only -r --root "$sha")
wiki_re='^(crates/|Cargo\.toml$|Cargo\.lock$|\.kiro/specs/|docs/wiki/(gen\.sh|SUMMARY\.in\.md)$|[A-Z_-]+\.md$)'
graph_re='^(crates/|deploy/runit/|Cargo\.toml$|Cargo\.lock$|scripts/crate-graph\.sh$)'
gen_paths='docs/wiki/src/crates docs/wiki/src/specs docs/wiki/src/SUMMARY.md docs/wiki/src/library/repo docs/crate-graph/crate-graph.cozo docs/crate-graph/crate-graph.json CHANGELOG.md'

# Pulled commits do not run the hook, so also renew a graph that is out of date.
graph_stale=0
if [ -f docs/crate-graph/crate-graph.json ] && ! bash scripts/crate-graph.sh --check; then
    graph_stale=1
fi

if [ "$graph_stale" = 1 ] || [ -f CHANGELOG.md ] || echo "$changed" | grep -Eq "$wiki_re|$graph_re"; then
    base=$(git rev-parse refs/heads/dev)
    git merge-base --is-ancestor "$sha" "$base" || exit 0
    scratch=$(mktemp -d)
    work="$scratch/checkout"
    trap 'cd "$REPO"; git worktree remove --force "$work"; rmdir "$scratch"' EXIT
    git worktree add --quiet --detach "$work" "$base"
    cd "$work"
    if echo "$changed" | grep -Eq "$wiki_re"; then
        sh docs/wiki/gen.sh
        echo "$(ts) wiki pages regenerated"
    fi
    if [ -f docs/crate-graph/crate-graph.json ] && { [ "$graph_stale" = 1 ] || echo "$changed" | grep -Eq "$graph_re"; }; then
        CARGO_NET_OFFLINE=true bash scripts/crate-graph.sh docs/crate-graph
        echo "$(ts) crate graph regenerated"
    fi
    if [ -f CHANGELOG.md ]; then
        sh scripts/changelog.sh \
            && echo "$(ts) changelog regenerated" \
            || echo "$(ts) changelog FAILED (run: sh scripts/changelog.sh)"
    fi
    # All staged bytes come from the committed snapshot or its generators.
    # shellcheck disable=SC2086
    git add -A -- $gen_paths
    if ! git diff --cached --quiet; then
        sh scripts/secret-guard.sh --staged
        new=$(git commit-tree "$(git write-tree)" -p "$base" \
            -m "docs(wiki): refresh generated pages for $short")
        cd "$REPO"
        if [ "$(git symbolic-ref --quiet HEAD)" = refs/heads/dev ] &&
           [ "$(git rev-parse HEAD)" = "$base" ]; then
            git -c merge.autostash=false merge --ff-only --no-overwrite-ignore "$new"
        else
            echo "$(ts) checkout moved during refresh; skipping $short"
        fi
    fi
    cd "$REPO"
fi

if command -v mdbook >/dev/null 2>&1 || [ -x "$HOME/.local/bin/mdbook" ]; then
    PATH="$PATH:$HOME/.local/bin" mdbook build docs/wiki >/dev/null 2>&1 \
        && echo "$(ts) book built: docs/wiki/build/index.html" \
        || echo "$(ts) book build FAILED (run: sh docs/wiki/build.sh)"
else
    echo "$(ts) mdbook not found; book not built"
fi
echo "$(ts) done $short"
