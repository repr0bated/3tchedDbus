#!/bin/sh
# scripts/changelog.sh — rewrite the generated half of CHANGELOG.md from Git.
#
# CHANGELOG.md has two halves. Everything above the "generated below" line is
# written by hand. Everything below it is made here:
#   - the changes made after the written half was last brought up to date,
#   - which release is live and what is only on dev,
#   - every change since the hackathon opened, by day.
# scripts/docs-refresh.sh (from .githooks/post-commit) runs this in the
# background after every commit on dev. By hand:
#   sh scripts/changelog.sh
#
# After editing the written half, set its "summary-through" comment to the
# newest commit it covers. Commits that only refresh generated pages are left
# out. Two commits with the same day and wording share one line. The output
# depends only on HEAD and the live release, so a second run changes nothing.
set -eu
cd "$(git rev-parse --show-toplevel)"
FILE=CHANGELOG.md
# Last commit before the submission period opened (2026-12-18 13:00 Eastern).
BASE=a1fe29338fdbc5c0af8b4625a38eb22d4b713c26
STATE=${DEV_RELEASE_STATE:-/mnt/@upper/golden-state.json}
MARK='<!-- generated below by scripts/changelog.sh; edit above this line -->'
export TZ=America/New_York LC_ALL=C
TAB=$(printf '\t')

grep -qxF "$MARK" "$FILE" || { echo "changelog: $FILE has lost its marker line" >&2; exit 1; }
through=$(sed -n 's/^<!-- summary-through: \([0-9a-f]*\) -->$/\1/p' "$FILE" | head -n 1)
git merge-base --is-ancestor "$BASE" HEAD
git merge-base --is-ancestor "$through" HEAD ||
    { echo "changelog: summary-through names no commit on this branch" >&2; exit 1; }

# The live commit comes from the release record. A checkout that cannot read it
# (another machine) keeps the one already written here.
live=$(sudo -n jq -er '.live.commit' "$STATE" 2>/dev/null || true)
git merge-base --is-ancestor "${live:-none}" HEAD 2>/dev/null ||
    live=$(sed -n 's/^<!-- live: \([0-9a-f]*\) -->$/\1/p' "$FILE" | tail -n 1)
git merge-base --is-ancestor "${live:-none}" HEAD 2>/dev/null || live=

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# render RANGE STYLE: STYLE is "days" (by day, then kind) or "flat" (by kind).
render() {
    git log --no-merges --abbrev=8 --date=format-local:"%Y-%m-%d${TAB}%B %-d" \
        --format='%H%x09%h%x09%cd%x09%s' "$1" |
    awk -F '\t' -v style="$2" -v pending="$tmp/pending" '
        BEGIN {
            while ((getline line < pending) > 0) dev[line] = 1
            n = split("Built,Fixed,Changed,Documented", kinds, ",")
        }
        $5 ~ /^docs\((wiki|crate-graph)\): refresh/ { next }
        {
            text = $5; kind = "Changed"; scope = ""
            if (match(text, /^[a-z]+(\([^)]*\))?!?: /)) {
                head = substr(text, 1, RLENGTH - 2)
                text = substr(text, RLENGTH + 1)
                type = head; sub(/[(!].*/, "", type)
                if (type == "feat") kind = "Built"
                else if (type == "fix") kind = "Fixed"
                else if (type == "docs") kind = "Documented"
                if (match(head, /\([^)]*\)/)) scope = substr(head, RSTART + 1, RLENGTH - 2)
            }
            text = toupper(substr(text, 1, 1)) substr(text, 2)
            gsub(/</, "\\&lt;", text)
            day = style == "days" ? $3 : "all"
            if (!(day in seen)) { seen[day] = 1; days[++nd] = day; title[day] = $4 }
            key = day SUBSEP kind SUBSEP scope SUBSEP text
            if (!(key in hash)) { row[day, kind, ++rows[day, kind]] = key; say[key] = text; at[key] = scope }
            hash[key] = hash[key] " `" $2 "`"
            if (!($1 in dev)) shipped[key] = 1
        }
        END {
            for (d = 1; d <= nd; d++) {
                day = days[d]
                if (style == "days") printf "\n### %s\n", title[day]
                for (k = 1; k <= n; k++) {
                    if (!rows[day, kinds[k]]) continue
                    printf "\n**%s**\n\n", kinds[k]
                    for (i = 1; i <= rows[day, kinds[k]]; i++) {
                        key = row[day, kinds[k], i]
                        printf "- %s%s%s%s\n", say[key], at[key] == "" ? "" : " (" at[key] ")",
                            hash[key], key in shipped ? "" : " *dev only*"
                    }
                }
            }
        }'
}
count() {
    git log --no-merges --format=%s "$1" | grep -Evc '^docs\((wiki|crate-graph)\): refresh' || true
}

if [ -n "$live" ]; then git rev-list "$live..HEAD" >"$tmp/pending"; else : >"$tmp/pending"; fi
now=$(git log -1 --abbrev=8 --date=format-local:'%B %-d, %Y at %-I:%M %p' --format='`%h` (%cd Eastern)')
total=$(count "$BASE..HEAD")
{
    sed "/^<!-- generated below/,\$d" "$FILE"
    echo "$MARK"
    [ -z "$live" ] || echo "<!-- live: $live -->"
    echo
    echo "## Newest work"
    echo
    if [ "$(count "$through..HEAD")" -gt 0 ]; then
        echo "Added by itself after each commit. The sections above do not cover these yet."
        render "$through..HEAD" flat
    else
        echo "Nothing since the sections above were written."
    fi
    echo
    echo "## Live, and only on dev"
    echo
    echo "Work is committed to the \`dev\` branch first and goes live with the next release."
    echo "This page was last brought up to date at $now."
    if [ -n "$live" ]; then
        waiting=$(count "$live..HEAD")
        echo "The release running then was built from \`$(git rev-parse --short=8 "$live")\`: $((total - waiting)) of the $total changes on this page are in it, and $waiting are only on \`dev\`."
        [ "$waiting" -eq 0 ] || { echo; echo "Only on \`dev\`:"; render "$live..HEAD" flat; }
    fi
    echo
    echo "## Every change, newest day first"
    echo
    echo "The $total changes since the hackathon opened, in the words of their commits."
    render "$BASE..HEAD" days
} >"$tmp/new"
cmp -s "$tmp/new" "$FILE" || cat "$tmp/new" >"$FILE"
