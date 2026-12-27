#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'requires root for staged owner checks' >&2; exit 1; }
here=$(cd -- "$(dirname -- "$0")" && pwd)
GOLDEN_LIB=1 source "$here/../golden.sh"
umask 022
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT
ACT_PREFIX=$tmp/host
ROOT=$tmp
TXN=$(mktemp -d "$ROOT/golden-transition.XXXXXX")
WORK=$tmp/release
SOURCE_REPO=$(cd -- "$here/../../../.." && pwd)
APPLY=1
mkdir -p "$TXN/plugin-bus" "$WORK/opt/op-build" "$ACT_PREFIX/etc/pam.d" "$ACT_PREFIX/usr/share/polkit-1/"{actions,rules.d}
printf '{}\n' > "$WORK/opt/op-build/execution-receipt.json"
jq -n --arg path "$tmp/previous" '{live:{path:$path}}' > "$TXN/state.before"
plugin_bus_build
plugin_bus_verify "$WORK" "$SOURCE_REPO"
PLUGIN_BUS_CANDIDATE=$WORK$PLUGIN_BUS_STAGE
bridge_policy_snapshot "$TXN/plugin-bus"
bridge_policy_install "$PLUGIN_BUS_CANDIDATE"
for file in "${BRIDGE_POLICIES[@]}"; do
    dest=$(bridge_policy_target "$file")
    [[ $dest == "$tmp"/* ]]
    cmp "$SOURCE_REPO/deploy/$file" "$dest"
done
printf 'site edit\n' >> "$dest"
if bridge_policy_install "$TXN/plugin-bus" 2>/dev/null; then echo 'overwrote a site edit' >&2; exit 1; fi
grep -qx 'site edit' "$dest"
cp -- "$PLUGIN_BUS_CANDIDATE/$file" "$dest"
bridge_policy_install "$TXN/plugin-bus"
for file in "${BRIDGE_POLICIES[@]}"; do [[ ! -e $(bridge_policy_target "$file") ]]; done
printf 'changed\n' >> "$PLUGIN_BUS_CANDIDATE/$file"
if (plugin_bus_verify "$WORK" "$SOURCE_REPO") 2>/dev/null; then echo 'accepted changed release policy' >&2; exit 1; fi
echo 'Bridge policy pin, installation, site edit protection and rollback passed'
