#!/bin/sh
# Read installed Forma data locally. No chat messages or service calls.
set -eu
binary=$(command -v forma) || { echo 'Install @foysalzihak/forma-cli@1.1.0 first.' >&2; exit 1; }
package=$(dirname "$(dirname "$(realpath "$binary")")")
jq -e '.name == "@foysalzihak/forma-cli" and .version == "1.1.0"' "$package/package.json" >/dev/null ||
    { echo 'Expected the npm installation of Forma 1.1.0.' >&2; exit 1; }
src=$package/src
case $# in
    0) ;;
    1) exec python3 "$src/scripts/search.py" "$1" reasoning_rules ;;
    *) echo 'Pass a single, quoted design topic or no arguments.' >&2; exit 1 ;;
esac

# Preserve Decision_Rules verbatim. Rule 18 contains duplicate keys.
jq '.[] | select(.No == "18" or .No == "92")' "$src/knowledge/reasoning_rules.json"
jq '.[] | select(.No == "1" or .No == "2") |
    {No, "Data Type", "When to Use", "When NOT to Use", "Accessibility Notes"}' "$src/knowledge/design_patterns.json"
jq '.[] | select(.No | IN("22", "33", "34", "37", "40", "79")) |
    {No, Issue, Do}' "$src/knowledge/ux_guidelines.json"
jq '.[] | select(.name | IN("Data Table", "Badge", "Progress Bar")) |
    {name, accessibility_rules}' "$src/components/library.json"
