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
# An explicitly selected isolated checkout must also be the release engine's
# source, not merely the input to dependency analysis. Pass its exact path
# through sudo only when requested; the normal truth-clone path is unchanged.
engine_env=(OP_DEV_RELEASE_ENTRY=dev-release.sh)
if [[ -n ${GOLDEN_SOURCE_REPO:-} ]]; then
    [[ ${GOLDEN_SOURCE_REPO} == "$repo" && ${GOLDEN_ALLOW_SOURCE_OVERRIDE:-0} == 1 ]] || {
        echo "source override must name this checkout and be explicitly enabled" >&2; exit 1;
    }
    engine_env+=("GOLDEN_SOURCE_REPO=$repo" GOLDEN_ALLOW_SOURCE_OVERRIDE=1)
fi

# Pin only the existing native projection. Never discover new targets after
# activation or reinterpret an arbitrary by-container disk as an identity.
view_bindings() {
    sudo -n incus --force-local --project default list --format=json | jq -r \
        --arg status "${1:-Running}" --arg target "${2:-}" '
        .[] | select(.type == "container" and .status == $status)
        | select($target == "" or .name == $target)
        | select(.expanded_devices["opdbus-views"] != null)
        | {type:"disk",source:("/run/mounts/by-container/"+.name+"/3tchedFS"),
           path:"/run/mounts/3tchedFS"} as $disk
        | .config["volatile.uuid"] as $uuid
        | (.config["volatile.idmap.base"] | tonumber) as $uid
        | if (.name | test("^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$"))
             and ($uuid | test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))
             and .devices["opdbus-views"] == $disk and .expanded_devices["opdbus-views"] == $disk
             and .expanded_config["security.idmap.isolated"] == "true" and $uid >= 65536
             and (.config["volatile.idmap.current"] | fromjson |
                  any(.Isuid and .Nsid == 0 and .Hostid == $uid and .Maprange == 65536))
          then [.name,$uuid,$uid] | @tsv
          else error("unrecognized native opdbus-views binding") end'
}

view_generation() {
    local src=/run/mounts/by-container/$1/3tchedFS
    case $(sudo -n findmnt -rn -M "$src" -o FSTYPE) in fuse|fuse.3tchedFS) ;; *) return 1;; esac
    sudo -n timeout 3 jq -er --argjson uid "$2" '
        select(.format == "3tchedfs/1" and .workspace_id == null and
               .mount_identity.kind == "container_bound" and .local_call_owner_uid == $uid
               and .surface == "3tched" and .mount_name == "3tched_fs")
        | .instance_uuid | strings | select(test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))
    ' "$src/.3tchedfs.json"
}

# Both a successful activation and a rollback can replace the host FUSE
# session. A build/preflight failure leaves its generation intact: no writes.
reattach_view() {
    local c=$1 uuid=$2 uid=$3 old=$4 generation current second deadline=$((SECONDS + 180))
    local -a native=(sudo -n incus --force-local --project default)
    # A stopped guest has no live mount namespace. Only defer an exact
    # match of the original UUID, isolated mapping and persistent disk.
    local pinned="$c"$'\t'"$uuid"$'\t'"$uid"
    while :; do
        current=$(view_bindings Stopped "$c") || return 1
        if [[ $current == "$pinned" ]]; then
            echo "$c: stopped during release, verified opdbus-views disk for next start"
            return 0
        fi
        generation=$(view_generation "$c" "$uid" 2>/dev/null) && break
        ((SECONDS < deadline)) || { echo "$c: no attested replacement view" >&2; return 1; }
        sleep 2
    done
    [[ $generation != "$old" ]] || return 0
    current=$(view_bindings) || return 1
    grep -Fxq -- "$pinned" <<<"$current" ||
        { echo "$c: native binding changed; refusing reattachment" >&2; return 1; }
    "${native[@]}" config device remove "$c" opdbus-views >/dev/null || return 1
    "${native[@]}" config device add "$c" opdbus-views disk \
        source="/run/mounts/by-container/$c/3tchedFS" path=/run/mounts/3tchedFS >/dev/null || return 1
    # The second mount is guest-owned. Never replace or unmount it here.
    "${native[@]}" exec "$c" -- zcall --mount /run/mounts/3tchedFS \
        --identity-mode container_bound methods identity_sled >/dev/null || return 1
    # Existing guests retain their managed secondary name across publication
    # and rollback. Select exactly one mount before doing any discovery.
    second=$("${native[@]}" exec "$c" -- sh -c '
        for path in /run/mounts/threetched /run/mounts/threetchedFS; do
            mountpoint -q "$path" || continue
            [ -z "${selected:-}" ] || exit 1
            selected=$path
        done
        [ -n "${selected:-}" ] && printf "%s\n" "$selected"
    ') || return 1
    case $second in /run/mounts/threetched|/run/mounts/threetchedFS) ;; *) return 1;; esac
    "${native[@]}" exec "$c" -- zcall --mount "$second" \
        --identity-mode guest_kernel methods threetched >/dev/null || return 1
    if "${native[@]}" exec "$c" -- systemctl cat op-grpc-bridge.service >/dev/null 2>&1; then
        "${native[@]}" exec "$c" -- systemctl reset-failed op-grpc-bridge.service || return 1
        "${native[@]}" exec "$c" -- systemctl restart op-grpc-bridge.service || return 1
    fi
    echo "$c: reattached opdbus-views"
}

if ((apply)); then
    bindings=$(view_bindings)
    declare -A generations=()
    while IFS=$'\t' read -r c uuid uid; do
        [[ -n $c ]] || continue
        generations[$c]=$(view_generation "$c" "$uid") ||
            { echo "$c: cannot pin existing container-bound view" >&2; exit 1; }
    done <<<"$bindings"
    rc=0
    sudo env "${engine_env[@]}" "$engine" dev-release "${args[@]}" --apply "${extra[@]}" || rc=$?
    while IFS=$'\t' read -r c uuid uid; do
        [[ -n $c ]] || continue
        if ! reattach_view "$c" "$uuid" "$uid" "${generations[$c]}"; then
            echo "$c: view recovery incomplete; inspect before retrying" >&2
            ((rc != 0)) || rc=1
        fi
    done <<<"$bindings"
    exit "$rc"
fi
exec sudo env "${engine_env[@]}" "$engine" dev-release "${args[@]}" "${extra[@]}"
