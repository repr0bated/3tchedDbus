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
# previous build's receipt is checked again inside the release lock.
# Use --since to widen the range to an earlier ancestor of the live commit.
set -euo pipefail

repo=$(git -C "$(dirname -- "$(readlink -f -- "$0")")" rev-parse --show-toplevel)
cd "$repo"
state=${DEV_RELEASE_STATE:-/mnt/@upper/golden-state.json}
since='' apply=0 extra=() given=("$@")
while (($#)); do
    case $1 in
        --since) since=${2:?--since needs a commit}; shift 2 ;;
        --apply) apply=1; shift ;;
        --) shift; extra=("$@"); break ;;
        -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

# Releases take turns with every other agent's build. The relay runs this script
# again when the compiler is free. Without a relay, release as before.
if ((apply)) && [[ -z ${OP_BUILD_TURN:-} ]] && op-agent-relay who >/dev/null 2>&1; then
    exec env OP_BUILD_TURN=1 op-agent-relay build --release \
        --from "${OP_AGENT_ID:-release-$$}" -- "$repo/dev-release.sh" "${given[@]}"
fi

# The bridge carries the crate graph of the source it is built from: finish a
# refresh that is still running, or make one, before anything is compared.
if ((apply)) && ! bash scripts/crate-graph.sh --check; then
    sh scripts/docs-refresh.sh "$(git rev-parse HEAD)" >>"$(git rev-parse --absolute-git-dir)/docs-refresh.log" 2>&1 || true
    bash scripts/crate-graph.sh --check || echo "warning: the crate graph is out of date; see .git/docs-refresh.log" >&2
fi

if live_commit=$(sudo -n jq -er '.live.commit' "$state"); then
    since=${since:-$live_commit}
    git merge-base --is-ancestor "$since" "$live_commit" ||
        { echo "--since must name the live commit or an ancestor of it" >&2; exit 1; }
elif [[ -z $since ]]; then
    echo "cannot read the live commit from $state; pass --since COMMIT" >&2
    exit 1
fi
since=$(git rev-parse --verify --end-of-options "$since^{commit}") || exit 1

# Include both endpoints of renames. Use NUL-delimited paths from Git so a
# quoted or multiline filename cannot hide a changed workspace package.
source "$repo/deploy/lib/golden/build-receipt.sh"
SOURCE_REPO=$repo
changed_json=$(release_changed_paths "$since")
if [[ -n ${live_commit:-} ]]; then
    live_root=$(sudo -n jq -er '.live.path' "$state")
    # A dirty release can differ from its own commit. Include its dirty
    # inputs even if the checkout has since discarded those changes.
    prior_paths=$(sudo -n jq -cer '
        if .version == 2 then .dirty_source_paths | arrays else ["Cargo.toml"] end
    ' "$live_root/opt/op-build/execution-receipt.json") || prior_paths='["Cargo.toml"]'
    changed_json=$(jq -nc --argjson a "$changed_json" --argjson b "$prior_paths" '$a + $b | unique')
fi
if [[ $changed_json == '[]' ]]; then
    echo "nothing changed since ${since:0:12}"
    exit 0
fi
changed=$(jq -r '.[]' <<<"$changed_json")

# The host shim routes builds into the chroot. Only read metadata here.
metadata=$(GOLDEN_CARGO_HOST=1 cargo metadata --format-version 1 --locked \
    --filter-platform x86_64-unknown-linux-gnu)
packages=$(release_changed_packages "$changed_json" <<<"$metadata")

echo "changed since ${since:0:12}:"
sed 's/^/  /' <<<"$changed"
if [[ -z $packages ]]; then
    # Config, unit, UI-pin and grant files ship in every release snapshot, so a
    # change to any release input still releases. dev-release needs one package;
    # op-plugins (opblob) is always part of a release and builds as a no-op
    # when unchanged.
    inputs=$(printf '%s\n' "${SOURCE_OPTIONAL_INPUTS[@]}")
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

# A new method or stream can need a capability that $ROOT does not hold yet; its
# calls are then refused before they run. Say so after the release. This grants
# nothing: `generate` only writes the script that the approvers sign.
warn_missing_capabilities() {
    local tool=/usr/local/libexec/op-dbus/bin/op-grants-materializer report
    if ! report=$(sudo -n "$tool" generate 2>&1); then
        echo "warning: could not compare the grants with the new catalog: ${report##*$'\n'}" >&2
    elif [[ $report != '0 of '* ]]; then
        printf 'warning: %s\n' "$report" >&2
    fi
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
    ((rc != 0)) || warn_missing_capabilities
    exit "$rc"
fi
exec sudo env "${engine_env[@]}" "$engine" dev-release "${args[@]}" "${extra[@]}"
