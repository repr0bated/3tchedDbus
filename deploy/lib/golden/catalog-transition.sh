# Sourced by the existing Golden command. Only opblob writes catalog bytes.
CATALOG_LIVE=/dev/shm/opdbus/plugin-blobs
CATALOG_PERSISTED=/var/lib/opdbus/plugin-blobs
catalog_identity() {
    if [[ ! -e $1 && ! -L $1 ]]; then printf 'absent\n'; return; fi
    [[ -d $1 && ! -L $1 ]] || return 1
    stat -c '%d:%i' "$1"
}
catalog_files() {
    local directory=$1 path name sha files='{}'
    [[ -d $directory && ! -L $directory && -f $directory/.manifest.json && ! -L $directory/.manifest.json ]] || return 1
    while IFS= read -r -d '' path; do
        [[ -f $path && ! -L $path ]] || return 1
        name=${path##*/}; sha=$(sha256sum "$path" | cut -d' ' -f1) || return 1
        files=$(jq -c --arg name "$name" --arg sha "$sha" '.+{($name):$sha}' <<<"$files") || return 1
    done < <(find "$directory" -maxdepth 1 \( -name '*.blob' -o -name .manifest.json \) -print0 | sort -z)
    jq -cS . <<<"$files"
}
catalog_uuid() {
    local uuid
    uuid=$(btrfs subvolume show "$1" | awk '$1=="UUID:" {print $2; exit}') || return 1
    [[ $uuid =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || return 1
    printf '%s\n' "$uuid"
}
# The coordinated publisher preserves exchanged directories. Reconcile actual
# device/inode identities AND complete bytes even if it reports an error.
catalog_copy() {
    local source=$1 destination=$2 label=$3 expected stage before stage_id op rc actual effect
    expected=$(catalog_files "$source") || return 1
    before=$(catalog_identity "$destination") || return 1
    mkdir -p -m 0700 "$CATALOG_OPERATIONS"
    op=$(mktemp -d "$CATALOG_OPERATIONS/$label.XXXXXX") || return 1
    stage=$(mktemp -d "${destination%/*}/.opblob-golden.XXXXXX") || return 1
    stage_id=$(catalog_identity "$stage") || return 1
    jq -n --arg source "$source" --arg destination "$destination" --arg stage "$stage" \
      --arg before "$before" --arg stage_id "$stage_id" --argjson files "$expected" \
      '{source:$source,destination:$destination,stage:$stage,before_identity:$before,stage_identity:$stage_id,expected_files:$files}' >"$op/intent.json" || return 1
    sync -f "$op/intent.json" && sync -f "$op" && sync -f "${destination%/*}" || return 1
    if env OPDBUS_RELEASE_CATALOG_STAGE="$stage" "$CATALOG_OPBLOB" persist "$source" "$destination" >"$op/publisher.log" 2>&1; then rc=0; else rc=$?; fi
    effect=unreconciled
    if [[ $(catalog_identity "$destination") == "$stage_id" && $(catalog_identity "$stage") == "$before" ]] &&
       actual=$(catalog_files "$destination") && [[ $actual == "$expected" ]] && sync -f "${destination%/*}"; then effect=published;
    elif [[ $(catalog_identity "$destination") == "$before" && $(catalog_identity "$stage") == "$stage_id" ]]; then effect=not-published; fi
    jq -n --arg effect "$effect" --argjson exit "$rc" '{effect:$effect,publisher_exit:$exit}' >"$op/result.json" || return 1
    sync -f "$op/result.json" && sync -f "$op" || return 1
    [[ $effect == published ]]
}
catalog_select_before() {
    local selection=$1 state=$2 data receipt expected uuid
    [[ -f $selection && ! -L $selection ]] || return 1
    data=$(jq -er .directory "$selection") || return 1
    [[ $data == "$ROOT/"catalog-before.*/data && $(realpath -e "$data") == "$data" ]] || return 1
    [[ $(btrfs property get -ts "$data" ro) == ro=true ]] || return 1
    uuid=$(catalog_uuid "$data") || return 1
    [[ $uuid == "$(jq -er .uuid "$selection")" ]] || return 1
    receipt=$data/receipt.json
    [[ -f $receipt && ! -L $receipt && $(act_sha "$receipt") == "$(jq -er .receipt_sha256 "$selection")" ]] || return 1
    CATALOG_OPBLOB=$LIVE$NATIVE_ARTIFACT_DIR/opblob
    [[ -f $CATALOG_OPBLOB && ! -L $CATALOG_OPBLOB && -x $CATALOG_OPBLOB ]] || return 1
    jq -e --arg state "$(act_sha "$state")" --arg publisher "$(act_sha "$CATALOG_OPBLOB")" \
      --arg manifest "$(jq -er .catalog_manifest_sha256 "$LIVE/opt/op-build/catalog-seal-receipt.json")" \
      --arg source "$(jq -er .source_digest "$LIVE/opt/op-build/execution-receipt.json")" \
      '.version==1 and .state_sha256==$state and .publisher_sha256==$publisher and .candidate_catalog_manifest_sha256==$manifest and .candidate_source_digest==$source' "$receipt" >/dev/null || return 1
    for expected in live persisted; do
        [[ $(catalog_files "$data/$expected") == "$(jq -cS --arg k "$expected" '.before[$k].files' "$receipt")" ]] || return 1
    done
    CATALOG_BEFORE_DATA=$data
}
catalog_current_known() {
    local kind=$1 destination=$2 actual before candidate
    actual=$(catalog_files "$destination") || return 1
    before=$(jq -cS --arg k "$kind" '.before[$k].files' "$CATALOG_BEFORE_DATA/receipt.json") || return 1
    candidate=$(catalog_files "$LIVE/usr/share/op-dbus/plugin-blobs") || return 1
    [[ $actual == "$before" || $actual == "$candidate" ]]
}
do_catalog_prepare() {
    if [[ $APPLY != 1 ]]; then would 'opblob-capture complete old live/persisted catalogs into a new immutable catalog-before receipt before publication'; return; fi
    require_lifecycle_lock; assert_no_cargo; tx_no_pending
    [[ -f $CANDIDATE_STATE && -f $STATE ]] || die 'cut a candidate before catalog-prepare'
    ACT_STATE=$CANDIDATE_STATE; LIVE=$(jq -er .live.path "$CANDIDATE_STATE")
    require_readonly_release "$LIVE"; verify_release_inputs "$LIVE"
    if catalog_select_before "$ROOT/golden-catalog-before.json" "$STATE"; then
        catalog_current_known live "$CATALOG_LIVE" && catalog_current_known persisted "$CATALOG_PERSISTED" || die 'catalog changed outside retained old/new inputs'
        return
    fi
    local dir data live_files persisted_files tmp
    live_files=$(catalog_files "$CATALOG_LIVE") || die 'old live catalog is unavailable'
    persisted_files=$(catalog_files "$CATALOG_PERSISTED") || die 'old persisted catalog is unavailable'
    dir=$(mktemp -d "$ROOT/catalog-before.XXXXXX"); chmod 0700 "$dir"
    data=$dir/data
    btrfs subvolume create "$data" >/dev/null; chmod 0700 "$data"
    CATALOG_OPBLOB=$LIVE$NATIVE_ARTIFACT_DIR/opblob; CATALOG_OPERATIONS=$dir/operations
    catalog_copy "$CATALOG_LIVE" "$data/live" capture-live || die 'old live catalog capture failed; preserve capture journal'
    catalog_copy "$CATALOG_PERSISTED" "$data/persisted" capture-persisted || die 'old persisted catalog capture failed; preserve capture journal'
    [[ $(catalog_files "$CATALOG_LIVE") == "$live_files" && $(catalog_files "$data/live") == "$live_files" &&
       $(catalog_files "$CATALOG_PERSISTED") == "$persisted_files" && $(catalog_files "$data/persisted") == "$persisted_files" ]] || die 'catalog changed while capturing old inputs'
    jq -n --arg state "$(act_sha "$STATE")" --arg publisher "$(act_sha "$CATALOG_OPBLOB")" \
      --arg manifest "$(jq -er .catalog_manifest_sha256 "$LIVE/opt/op-build/catalog-seal-receipt.json")" \
      --arg source "$(jq -er .source_digest "$LIVE/opt/op-build/execution-receipt.json")" \
      --argjson live "$live_files" --argjson persisted "$persisted_files" \
      '{version:1,state_sha256:$state,publisher_sha256:$publisher,candidate_catalog_manifest_sha256:$manifest,candidate_source_digest:$source,before:{live:{files:$live},persisted:{files:$persisted}}}' >"$data/receipt.json"
    sync -f "$data/receipt.json"; sync -f "$data"
    btrfs property set -ts "$data" ro true
    [[ $(btrfs property get -ts "$data" ro) == ro=true ]] || die 'catalog-before did not seal'
    tmp=$(mktemp "$ROOT/.catalog-before.XXXXXX"); chmod 0600 "$tmp"
    jq -n --arg directory "$data" --arg uuid "$(catalog_uuid "$data")" --arg sha "$(act_sha "$data/receipt.json")" \
      '{directory:$directory,uuid:$uuid,receipt_sha256:$sha}' >"$tmp"
    sync -f "$tmp"; mv -T "$tmp" "$ROOT/golden-catalog-before.json"; sync -f "$ROOT"
    log "immutable catalog-before: $data/receipt.json"
}
# After a committed transition keep the selected catalog-before (the restore
# source for the next transition) and the newest other one; delete the rest,
# readonly data subvolume first. One still mounted is kept and reported.
prune_catalog_befores() {
    local selected dir data kept=0 deleted=0 spare=''
    selected=$(jq -er .directory "$ROOT/golden-catalog-before.json" 2>/dev/null) || selected=
    while read -r _ dir; do
        [[ $dir/data == "$selected" ]] && continue
        spare=$dir; break
    done < <(find "$ROOT" -mindepth 1 -maxdepth 1 -type d -name 'catalog-before.*' -printf '%T@ %p\n' | sort -rn)
    for dir in "$ROOT"/catalog-before.*; do
        [[ -d $dir && ! -L $dir && $dir == "$(normalize_path "$dir")" ]] || continue
        data=$dir/data
        if [[ $data == "$selected" || $dir == "$spare" ]]; then kept=$((kept + 1)); continue; fi
        if findmnt -rn -o TARGET,SOURCE,OPTIONS | grep -qF -- "$dir/"; then
            warn "retained mounted catalog-before: ${dir#"$ROOT/"}"; kept=$((kept + 1)); continue
        fi
        if [[ $APPLY != 1 ]]; then would "delete retired ${dir#"$ROOT/"}"; deleted=$((deleted + 1)); continue; fi
        if is_subvolume "$data" && ! btrfs subvolume delete "$data" >/dev/null; then
            warn "could not delete catalog-before subvolume: ${dir#"$ROOT/"}/data"; kept=$((kept + 1)); continue
        fi
        rm -rf --one-file-system -- "$dir" || { warn "could not remove ${dir#"$ROOT/"}"; kept=$((kept + 1)); continue; }
        log "deleted retired ${dir#"$ROOT/"}"; deleted=$((deleted + 1))
    done
    log "catalog-before retention: kept=$kept deleted=$deleted (selected + one other)"
    prune_catalog_stages "$CATALOG_LIVE"
    prune_catalog_stages "$CATALOG_PERSISTED"
}
# Every publication leaves the catalog it replaced beside the live one, in
# memory for the live side. Keep the newest and any that a mount still shows.
prune_catalog_stages() {
    local parent=${1%/*} dir kept=0 deleted=0
    while read -r _ dir; do
        [[ $dir == "$parent"/.opblob-golden.?????? && -d $dir && ! -L $dir ]] || continue
        if ((kept == 0)) || grep -qsF -- "/${dir##*/} " /proc/[0-9]*/mountinfo; then kept=$((kept + 1)); continue; fi
        if [[ $APPLY != 1 ]]; then deleted=$((deleted + 1)); continue; fi
        rm -rf --one-file-system -- "$dir" || { warn "could not remove $dir"; kept=$((kept + 1)); continue; }
        deleted=$((deleted + 1))
    done < <(find "$parent" -mindepth 1 -maxdepth 1 -type d -name '.opblob-golden.*' -printf '%T@ %p\n' | sort -rn)
    log "replaced catalogs in $parent: kept=$kept deleted=$deleted (newest + mounted)"
}
tx_validate_catalog() {
    catalog_select_before "$ROOT/golden-catalog-before.json" "$STATE" || die 'immutable catalog-before receipt required; run catalog-prepare BEFORE any live publication'
    catalog_current_known live "$CATALOG_LIVE" && catalog_current_known persisted "$CATALOG_PERSISTED" || die 'live/persisted catalog differs from both retained release inputs'
}
tx_catalog_publish() {
    CATALOG_OPERATIONS=$TXN/catalog-operations
    catalog_copy "$LIVE/usr/share/op-dbus/plugin-blobs" "$CATALOG_PERSISTED" publish-persisted || return 1
    catalog_copy "$CATALOG_PERSISTED" "$CATALOG_LIVE" publish-live
}
# catalog_copy publishes by exchanging directories, so a container whose disk
# device binds $CATALOG_PERSISTED keeps the old, renamed .opblob-golden.*
# directory and its 3tchedFS pins the replaced catalog (ESTALE at every door
# read). Re-attach each such device on the published directory and restart
# the container's 3tchedFS views so they reseal against the new catalog.
# A browser reader can remain in an uninterruptible FUSE request after the
# guest bridge exits. Its stop job then prevents the pending mount restart.
# Match the init's own mount to the guest daemon's kernel FD before aborting
# the one stranded request. Never select a connection by guest output.
catalog_unblock_reader() (
    local init bridge daemon minor jobs
    init=$(incus --force-local --project default list "$1" --format json |
        jq -er --arg n "$1" '.[] | select(.name==$n and .status=="Running") | .state.pid') || return 1
    [[ $init =~ ^[0-9]+$ && $init -gt 1 ]] || return 1
    bridge=$(pgrep -P "$init" -x op-grpc-bridge) || return 1
    [[ $bridge =~ ^[0-9]+$ ]] && grep -q '^State:.*Z ' "/proc/$bridge/status" &&
        grep -qs 'fuse_simple_request' /proc/"$bridge"/task/*/wchan || return 1
    jobs=$(timeout 5 incus --force-local --project default exec "$1" -- busctl call \
        org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager ListJobs) || return 1
    [[ $jobs == *'"3tchedfs.service" "restart" "waiting"'* &&
       $jobs == *'"op-grpc-bridge.service" "restart" "running"'* ]] || return 1
    minor=$(awk '$5=="/run/mounts/3tchedFS" && $(NF-2)=="fuse.3tchedFS" && $(NF-1)=="3tchedFS" {print $3}' "/proc/$init/mountinfo")
    [[ $minor =~ ^0:([0-9]+)$ ]] || return 1
    minor=${BASH_REMATCH[1]}
    for daemon in $(pgrep -P "$init" -x 3tched-fs); do
        grep -qs "^fuse_connection:[[:space:]]*$minor$" /proc/"$daemon"/fdinfo/* || continue
        unshare --mount --propagation private sh -ec '
            mount -t fusectl none /sys/fs/fuse/connections
            cd "/sys/fs/fuse/connections/$1"
            [ "$(cat waiting)" = 1 ]
            grep -qs fuse_simple_request /proc/"$2"/task/*/wchan
            echo 1 >abort
        ' sh "$minor" "$bridge" || return 1
        log "container $1: released blocked browser reader on guest FUSE connection $minor"
        return 0
    done
    return 1
)

catalog_guest_restart() {
    local guest=$1 projected_primary=$2 worker i
    shift 2
    timeout 150 "$@" &
    worker=$!
    if [[ $projected_primary == false ]]; then
        for i in {1..15}; do
            kill -0 "$worker" 2>/dev/null || break
            sleep 1
        done
        if kill -0 "$worker" 2>/dev/null; then
            catalog_unblock_reader "$guest" || :
        fi
    fi
    wait "$worker"
}

catalog_native_inventory() {
    if command -v incus >/dev/null 2>&1; then
        incus --force-local --project default list --format json
        return
    fi
    # A host without Incus has no native bindings. A missing client on a
    # configured host must never turn an unknown inventory into an empty one.
    local path
    for path in /var/lib/incus /run/incus /etc/runit/runsvdir/default/incus; do
        [[ ! -e $path && ! -L $path ]] || { warn 'Incus installation found without its inventory client' >&2; return 1; }
    done
    printf '[]\n'
}

catalog_rebind_containers() {
    local name device projected args restarted=0 failed=0 bindings
    local -a native=(incus --force-local --project default) options
    bindings=$(catalog_native_inventory | jq -r --arg src "$CATALOG_PERSISTED" '
        .[] | select(.type == "container" and .status == "Running") | .name as $n
        | .expanded_devices as $devices
        | (($devices | has("opdbus-views")) or
            ($devices["3tched"].type == "disk" and $devices["3tched"].path == "/run/mounts/3tchedFS")) as $projected
        | $devices | to_entries[]
        | select(.value.type == "disk" and .value.source == $src)
        | [$n, .key, $projected, (.value | del(.type) | to_entries | sort_by(.key) | map("\(.key)=\(.value)") | join(" "))] | @tsv' |
        LC_ALL=C sort) || { warn 'cannot inventory native guest catalog bindings'; return 1; }
    # A failed device add leaves nothing for the next inventory to discover.
    # Do not mark recovery complete with a missing or changed guest binding.
    if [[ -f $TXN/catalog-bindings ]]; then
        cmp -s "$TXN/catalog-bindings" - <<<"$bindings" ||
            { warn 'native guest catalog bindings changed; reconcile the transaction inventory'; return 1; }
    else
        printf '%s\n' "$bindings" >"$TXN/catalog-bindings" && sync -f "$TXN" || return 1
    fi
    while IFS=$'\t' read -r name device projected args; do
        [[ -n $name && -n $device ]] || continue
        if ! "${native[@]}" config device show "$name" | grep -Fx "$device:" >/dev/null; then
            warn "container $name catalog device $device comes from a profile; re-attach it there"; failed=$((failed + 1)); continue
        fi
        read -r -a options <<<"$args"
        if "${native[@]}" config device remove "$name" "$device" >/dev/null &&
           "${native[@]}" config device add "$name" "$device" disk "${options[@]}" >/dev/null &&
           catalog_guest_restart "$name" "$projected" "${native[@]}" exec "$name" -- sh -ec '
               # Only restart guest-owned mounts. A projected primary belongs
               # to the host bridge and its reattachment runs separately.
               projected=$1
               method_check=$2
               set -- threetchedfs
               if [ "$projected" = false ]; then set -- 3tchedfs threetchedfs; fi
               if [ -d /run/systemd/system ]; then
                   systemctl daemon-reload
                   for unit do
                       systemctl restart "$unit.service"
                       systemctl is-active --quiet "$unit.service"
                   done
               else
                   for unit do
                       service=/etc/runit/runsvdir/default/$unit
                       [ -x "$service/run" ] && [ ! -e "$service/down" ] || exit 1
                       sv -w 30 restart "$service"
                   done
               fi
               # Existing guest-fuse-view and systemd units retain threetchedFS.
               # New units use threetched. Neither an unmounted directory nor
               # a failed call is a reason to probe another identity.
               primary=/run/mounts/3tchedFS
               i=0
               while :; do
                   second=
                   for path in /run/mounts/threetchedFS /run/mounts/threetched; do
                       if mountpoint -q "$path"; then
                           [ -z "$second" ] || { echo "ambiguous secondary mounts" >&2; exit 1; }
                           second=$path
                       fi
                   done
                   if [ -n "$second" ] && { [ "$projected" = true ] || mountpoint -q "$primary"; }; then break; fi
                   i=$((i + 1)); [ "$i" -le 30 ] || exit 1; sleep 1
               done
               # Some installed guests ship the mount client without zcall.
               # Choose once, before discovery. Both clients attest the actual
               # guest-kernel mount; never retry a failed read via another client.
               if [ -e /usr/local/bin/zcall ] || [ -L /usr/local/bin/zcall ]; then
                   client=/usr/local/bin/zcall
               elif command -v zcall >/dev/null; then
                   client=zcall
               else
                   client=/usr/local/libexec/op-dbus/bin/3tched-fs
                   [ -f "$client" ] && [ -x "$client" ] && [ ! -L "$client" ] || exit 1
               fi
               discover() {
                   if [ "$client" = /usr/local/libexec/op-dbus/bin/3tched-fs ]; then
                       description=$("$client" describe --mount "$1" --guest-kernel --plugin "$2") || return 1
                       printf "%s\n" "$description" | jq -se --arg plugin "$2" "$method_check" >/dev/null
                   else
                       "$client" --mount "$1" --identity-mode guest_kernel methods "$2" >/dev/null
                   fi
               }
               if [ "$projected" = false ]; then discover "$primary" identity_sled; fi
               discover "$second" threetched
           ' sh "$projected" '
               length == 1 and (.[0].methods | type == "array" and length > 0 and
                 all(.[]; .plugin_id == $plugin and (.method | type == "string" and length > 0)
                   and (.declaration | type == "object")))
           ' </dev/null; then
            log "container $name: catalog re-attached on $CATALOG_PERSISTED; 3tchedFS restarted"; restarted=$((restarted + 1))
        else
            warn "container $name: catalog re-attach or 3tchedFS restart failed"; failed=$((failed + 1))
        fi
    done <<<"$bindings"
    log "container catalogs: re-attached=$restarted failed=$failed"
    [[ $failed == 0 ]]
}
tx_catalog_restore() {
    [[ -f $TXN/catalog-attempted ]] || return 0
    catalog_select_before "$TXN/catalog-selection.json" "$TXN/state.before" || return 1
    catalog_current_known live "$CATALOG_LIVE" && catalog_current_known persisted "$CATALOG_PERSISTED" || return 1
    local kind destination expected
    CATALOG_OPERATIONS=$TXN/catalog-operations
    for kind in persisted live; do
        case $kind in persisted) destination=$CATALOG_PERSISTED;; live) destination=$CATALOG_LIVE;; esac
        expected=$(jq -cS --arg k "$kind" '.before[$k].files' "$CATALOG_BEFORE_DATA/receipt.json") || return 1
        [[ $(catalog_files "$destination") != "$expected" ]] || continue
        catalog_copy "$CATALOG_BEFORE_DATA/$kind" "$destination" "restore-$kind" || return 1
    done
}
