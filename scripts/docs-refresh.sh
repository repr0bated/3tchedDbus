#!/bin/sh
# scripts/docs-refresh.sh — keep the wiki and the crate graph current after
# every commit on dev (owner, 2026-12-14: "it needs to be automatically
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
#   3. records any changed generated files as one follow-up commit
#      "docs(wiki): refresh generated pages for <sha>" on dev, built from a
#      private index so nobody's staged work is touched, and moved onto dev
#      only if dev still points at the commit it was built on;
#   4. rebuilds the HTML book (mdbook build) into docs/wiki/build/ (ignored).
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
# One worker at a time; a later commit waits for the earlier refresh.
exec 9>"$GITDIR/docs-refresh.lock"
flock 9
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
short=$(git rev-parse --short "$sha")
echo "$(ts) start $short"

changed=$(git diff-tree --no-commit-id --name-only -r --root "$sha")
wiki_re='^(crates/|Cargo\.toml$|Cargo\.lock$|\.kiro/specs/|docs/wiki/(gen\.sh|SUMMARY\.in\.md)$|[A-Z_-]+\.md$)'
graph_re='^(crates/|deploy/runit/|Cargo\.toml$|Cargo\.lock$|scripts/crate-graph\.sh$)'
gen_paths='docs/wiki/src/crates docs/wiki/src/specs docs/wiki/src/SUMMARY.md docs/wiki/src/library/repo docs/crate-graph/crate-graph.cozo docs/crate-graph/crate-graph.json'

if echo "$changed" | grep -Eq "$wiki_re"; then
    sh docs/wiki/gen.sh && echo "$(ts) wiki pages regenerated"
else
    echo "$(ts) wiki pages: no source change"
fi
if [ ! -f docs/crate-graph/crate-graph.json ]; then
    echo "$(ts) crate graph: none exists, not generated"
elif echo "$changed" | grep -Eq "$graph_re"; then
    CARGO_NET_OFFLINE=true bash scripts/crate-graph.sh docs/crate-graph && echo "$(ts) crate graph regenerated"
else
    echo "$(ts) crate graph: no relevant change"
fi

# shellcheck disable=SC2086
if [ -n "$(git status --porcelain -- $gen_paths)" ]; then
    base=$(git rev-parse refs/heads/dev)
    tmpidx="$GITDIR/docs-refresh.index"
    rm -f "$tmpidx"
    GIT_INDEX_FILE="$tmpidx" git read-tree "$base"
    # shellcheck disable=SC2086
    GIT_INDEX_FILE="$tmpidx" git add -A -- $gen_paths
    tree=$(GIT_INDEX_FILE="$tmpidx" git write-tree)
    if [ "$tree" = "$(git rev-parse "$base^{tree}")" ]; then
        echo "$(ts) generated files already match dev"
    else
        msg="docs(wiki): refresh generated pages for $short

Automatic refresh by scripts/docs-refresh.sh after $short."
        new=$(printf '%s\n' "$msg" | git commit-tree "$tree" -p "$base")
        if git update-ref -m "docs-refresh: $short" refs/heads/dev "$new" "$base"; then
            # Bring the shared index in line for the generated paths only.
            # shellcheck disable=SC2086
            for i in 1 2 3 4 5; do git reset -q "$new" -- $gen_paths 2>/dev/null && break; sleep 2; done
            echo "$(ts) committed $(git rev-parse --short "$new") on dev"
        else
            echo "$(ts) dev moved during refresh; the next commit refreshes again"
        fi
    fi
    rm -f "$tmpidx"
else
    echo "$(ts) generated files unchanged"
fi

if command -v mdbook >/dev/null 2>&1 || [ -x "$HOME/.local/bin/mdbook" ]; then
    PATH="$PATH:$HOME/.local/bin" mdbook build docs/wiki >/dev/null 2>&1 \
        && echo "$(ts) book built: docs/wiki/build/index.html" \
        || echo "$(ts) book build FAILED (run: sh docs/wiki/build.sh)"
else
    echo "$(ts) mdbook not found; book not built"
fi
echo "$(ts) done $short"
