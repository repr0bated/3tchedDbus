#!/usr/bin/env bash
# dev-release.sh — the everyday development release on antix1.
#
# This is the ONLY dev entry point. activate-golden.sh is client delivery
# (full workspace build + btrfs send/receive); do not use it for dev.
#
# Finds the workspace crates changed since the live dev build's source commit
# (committed, staged, unstaged and untracked), follows reverse dependencies to
# every binary package that links one of them, and builds only those packages
# in the warm build target (all other binaries stay from the last build),
# reseals, then swaps the overlay at /opt/op-dbus/current with rollback kept.
# Without --apply it prints the plan only.
#
# Usage: ./dev-release.sh [--since COMMIT] [--apply] [-- extra dev-release args]
#
# The base is the live release's commit (golden-state.json `live.commit`). A
# previous partial dev-release rebuilt only its named packages, so older
# binaries may predate that commit; pass --since to widen the range.
set -euo pipefail

repo=$(git -C "$(dirname -- "$(readlink -f -- "$0")")" rev-parse --show-toplevel)
cd "$repo"
state=${DEV_RELEASE_STATE:-/mnt/@upper/golden-state.json}
since='' apply=0 extra=()
while (($#)); do
    case $1 in
        --since) since=${2:?--since needs a commit}; shift 2 ;;
        --apply) apply=1; shift ;;
        --) shift; extra=("$@"); break ;;
        -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [[ -z $since ]]; then
    # Diff against what is LIVE, not the build OS receipt: a failed or stopped
    # build rewrites that receipt without deploying anything.
    since=$(sudo -n jq -r '.live.commit // empty' "$state") && [[ -n $since ]] ||
        { echo "cannot read the live commit from $state; pass --since COMMIT" >&2; exit 1; }
    live_receipt=$(sudo -n jq -r '.live.path // empty' "$state")/opt/op-build/execution-receipt.json
    partial=$(sudo -n jq -r '(.partial_packages // []) | join(" ")' "$live_receipt" 2>/dev/null || true)
    [[ -z $partial ]] || echo "note: live release ($since) rebuilt only: $partial" >&2
fi
git rev-parse --verify -q "$since^{commit}" >/dev/null || { echo "unknown commit: $since" >&2; exit 1; }

changed=$( { git diff --name-only "$since"; git ls-files --others --exclude-standard; } | sort -u)
if [[ -z $changed ]]; then
    echo "nothing changed since ${since:0:12}"
    exit 0
fi

# The host cargo shim routes into the build chroot under /srv/git; metadata is
# read-only, so read it with the real host cargo.
metadata=$(GOLDEN_CARGO_HOST=1 cargo metadata --format-version 1 --locked \
    --filter-platform x86_64-unknown-linux-gnu 2>/dev/null)

packages=$(jq -r --arg root "$repo/" --arg changed "$changed" '
    ($changed | split("\n") | map(select(length > 0))) as $files
    | .workspace_members as $ws
    | [.packages[] | select(.id as $id | $ws | index($id))] as $pkgs
    # A root manifest or lockfile change can affect every package.
    | (if any($files[]; . == "Cargo.toml" or . == "Cargo.lock")
       then [$pkgs[].id]
       else [$pkgs[] | (.manifest_path | rtrimstr("Cargo.toml") | ltrimstr($root)) as $dir
             | select($dir != "" and any($files[]; startswith($dir))) | .id]
       end) as $seeds
    | [.resolve.nodes[] | select(.id as $id | $ws | index($id)) | .id as $user
       | .deps[] | select(.pkg as $d | $ws | index($d)) | {dep: .pkg, user: $user}] as $edges
    | {set: $seeds, frontier: $seeds}
    | until(.frontier | length == 0;
        . as $s
        | ([$edges[] | select(.dep as $d | $s.frontier | index($d)) | .user] | unique
           | map(select(. as $u | $s.set | index($u) | not))) as $new
        | {set: ($s.set + $new), frontier: $new})
    | .set as $hit
    | [$pkgs[] | select(.id as $id | $hit | index($id))
       | select(any(.targets[]; .kind | index("bin"))) | .name] | unique | .[]
' <<<"$metadata")

echo "changed since ${since:0:12}:"
sed 's/^/  /' <<<"$changed"
if [[ -z $packages ]]; then
    # Config, unit, UI-pin and grant files ship in every release snapshot, so a
    # change to any release input still releases. dev-release needs one package;
    # op-plugins (opblob) is always part of a release and builds as a no-op
    # when unchanged.
    inputs=$(bash -c 'source "$1" >/dev/null 2>&1 || true
        printf "%s\n" "${SOURCE_OPTIONAL_INPUTS[@]}"' _ "$repo/deploy/lib/golden/build-receipt.sh" 2>/dev/null |
        sed '/^$/d')
    hit=$(while IFS= read -r file; do
        while IFS= read -r input; do
            if [[ $file == "$input" || $file == "$input"/* ]]; then echo "$file"; break; fi
        done <<<"$inputs"
    done <<<"$changed")
    if [[ -z $hit ]]; then
        echo "no binary package or release input changed; nothing to release"
        exit 0
    fi
    echo "release inputs changed (no crate): ${hit//$'\n'/ }"
    packages=op-plugins
fi
args=()
while IFS= read -r pkg; do args+=(-p "$pkg"); done <<<"$packages"
echo "packages: ${packages//$'\n'/ }"
# The shared release engine lives under deploy/lib/golden; dev reaches it only
# through this script. The engine refuses dev-release without this marker, set
# after sudo's env_reset so it reaches the engine.
engine=$repo/deploy/lib/golden/golden.sh

# A container-bound 3tchedFS view (/run/mounts/by-container/<name>/...) is a
# bind of the host bridge's FUSE mount. The release restarts the bridge, which
# leaves every container's bind dead (ENOTCONN) and its guest door down. Once
# the bridge has the view back, re-add each such disk device and restart the
# guest door, so the release brings them back itself.
reattach_views() {
    local c dev src path deadline
    while IFS= read -r c; do
        while IFS=$'\t' read -r dev src path; do
            [[ $src == /run/mounts/by-container/"$c"/* ]] || continue
            deadline=$((SECONDS + 180))
            until sudo -n mountpoint -q "$src"; do
                if ((SECONDS >= deadline)); then
                    echo "view $src did not come back; $c device $dev left as is" >&2
                    continue 2
                fi
                sleep 2
            done
            sudo -n incus config device remove "$c" "$dev" >/dev/null
            sudo -n incus config device add "$c" "$dev" disk source="$src" path="$path" >/dev/null
            if sudo -n incus exec "$c" -- systemctl cat op-grpc-bridge.service >/dev/null 2>&1; then
                sudo -n incus exec "$c" -- systemctl reset-failed op-grpc-bridge.service 2>/dev/null || true
                sudo -n incus exec "$c" -- systemctl restart op-grpc-bridge.service
            fi
            echo "re-attached $c $dev ($src) and restarted its door"
        done < <(sudo -n incus query "/1.0/instances/$c" |
            jq -r '.devices | to_entries[] | select(.value.type == "disk")
                | [.key, .value.source // "", .value.path // ""] | @tsv')
    done < <(sudo -n incus list -f json | jq -r '.[] | select(.status == "Running") | .name')
}

if ((apply)); then
    rc=0
    sudo env OP_DEV_RELEASE_ENTRY=dev-release.sh "$engine" dev-release "${args[@]}" --apply "${extra[@]}" || rc=$?
    reattach_views
    exit "$rc"
fi
exec sudo env OP_DEV_RELEASE_ENTRY=dev-release.sh "$engine" dev-release "${args[@]}" "${extra[@]}"
