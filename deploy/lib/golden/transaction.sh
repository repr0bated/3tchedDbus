# Sourced by golden.sh. State is published only after every owner succeeds.
# An interrupted journal blocks another transition until explicit recovery.
tx_phase() {
    local phase=$1 tmp
    tmp=$(mktemp "$ROOT/.transaction.XXXXXX") || return 1
    jq -n --arg phase "$phase" --arg directory "$TXN" --arg candidate "$CANDIDATE_STATE" \
      --arg pending "${2:-}" '
      {version:1,phase:$phase,transaction_dir:$directory,candidate_state:$candidate}
      + (if $pending=="" then {} else {pending_projection:$pending} end)' >"$tmp" &&
        chmod 0600 "$tmp" && sync -f "$tmp" &&
        mv -T "$tmp" "$ROOT/golden-transaction.json" && sync -f "$ROOT"
}
# Publish the host selection needed by the offline guest installer, not a
# claim of TLS readiness. Recheck the offline boundary at the commit point.
tx_finish_owners() {
    local phase=$1 pending=
    if [[ $TX_PROJECTION_PENDING == 1 ]]; then
        br_offline_migration || return 1
        pending=awaiting-first-guest
        warn 'projection pending: after guest startup run recover --apply to verify TLS readiness'
    fi
    if [[ $phase == committed ]]; then
        atomic_state <"$TXN/candidate.json"
    fi
    tx_phase "$phase" "$pending"
}
tx_no_pending() {
    [[ ! -f $ROOT/golden-transaction.json ]] ||
      jq -e --arg verb "${VERB:-}" '
        (.phase=="committed" or .phase=="rolled-back") and
        (.pending_projection==null or $verb=="rollback")
      ' "$ROOT/golden-transaction.json" >/dev/null ||
        die 'unfinished transition or pending TLS projection; use recover --apply before another deploy'
}
# tx_snapshot_owners [all|projection]: projection journals only the projected
# binary paths (opblob, op-chat-shell) and admin-down FUSE confs (the
# live-release projection verb).
tx_snapshot_owners() {
    local mode=${1:-all} svc bin path health decision detail i=0 dir view old
    if [[ $mode == all ]]; then
        while IFS='|' read -r svc bin path health decision detail; do
            [[ $decision == swap ]] || continue
            dir=$TXN/service-$i; mkdir "$dir"
            path=$ACT_PREFIX$path
            printf '%s\n' "$svc" >"$dir/service"; printf '%s\n' "$path" >"$dir/path"
            printf '%s\n' "$health" >"$dir/health"
            if [[ -L $path ]]; then readlink "$path" >"$dir/link"
            elif [[ -f $path ]]; then cp -p "$path" "$dir/binary"
            elif [[ -e $path ]]; then die 'unsupported prior service target'; fi
            i=$((i+1))
        done < <(act_rows)
    fi
    while read -r bin path; do
        mkdir "$TXN/$bin"
        printf '%s\n' "$path" >"$TXN/$bin/path"
        if [[ -L $path ]]; then readlink "$path" >"$TXN/$bin/link"
        elif [[ -e $path ]]; then die "$bin path is not a golden symlink: $path"
        else touch "$TXN/$bin/absent"; fi
    done < <(act_projections)
    # Host GUI live path (dashboard-release). Guest seeds consume the sibling
    # tree under the release OS; host activation flips only this path.
    if [[ $mode == all ]]; then
        mkdir "$TXN/ui"
        path=$ACT_PREFIX$ACT_UI_LIVE
        printf '%s\n' "$path" >"$TXN/ui/path"
        if [[ -L $path ]]; then readlink "$path" >"$TXN/ui/link"
        elif [[ -d $path ]]; then
            mkdir "$TXN/ui/tree"
            cp -a -- "$path/." "$TXN/ui/tree/"
        elif [[ -e $path ]]; then die "unsupported prior UI live target: $path"
        else touch "$TXN/ui/absent"; fi
    fi
    for view in 3tchedFS threetched; do
        case $view in 3tchedFS) svc=3tched-fs;; *) svc=threetched-fs;; esac
        dir=$ACT_ENABLED_DIR/$svc
        [[ -f $dir/conf ]] || continue
        # Administratively down (runit down file) and unmounted: conf pin only,
        # never started; rollback restores the conf bytes and leaves it down.
        if [[ -e $dir/down ]] && ! mountpoint -q "/run/mounts/$view"; then
            mkdir "$TXN/fuse-$view"
            cp -p "$dir/conf" "$TXN/fuse-$view/conf"
            printf '%s\n' "$dir" >"$TXN/fuse-$view/service"
            touch "$TXN/fuse-$view/admin-down"
            continue
        fi
        [[ $mode == all ]] || continue
        mkdir "$TXN/fuse-$view"
        cp -p "$dir/conf" "$TXN/fuse-$view/conf"
        printf '%s\n' "$dir" >"$TXN/fuse-$view/service"
        timeout 10 jq -ce '.mount_identity | select(.kind=="host_session" or .kind=="guest_kernel")' \
            "/run/mounts/$view/.3tchedfs.json" >"$TXN/fuse-$view/identity.json"
        old=$(sed -n "s/^OPDBUS_FUSE_BINARY='\{0,1\}\([^']*\)'\{0,1\}$/\1/p" "$dir/conf")
        [[ -n $old ]] || old=$(readlink -f /usr/local/libexec/op-dbus/bin/3tched-fs)
        [[ -f $old && -x $old && ! -L $old ]] || die 'prior FUSE binary is unavailable'
        printf '%s\n' "$old" >"$TXN/fuse-$view/binary"
    done
}
tx_mount_prepare() {
    local i target expected options stage
    expected=$(jq -er .live.path "$TXN/state.before")
    for i in 0 1; do
        case $i in 0) target=/run/opdbus-os-golden;; *) target=/run/opdbus-os-live;; esac
        mkdir "$TXN/alias-$i"
        printf '%s\n' "$target" >"$TXN/alias-$i/target"
        if mountpoint -q "$target"; then
            options=$(findmnt -rn -M "$target" -o OPTIONS)
            [[ $(findmnt -rn -M "$target" -o FSTYPE) == overlay && ,$options, == *",lowerdir=$expected,"* ]] ||
                die 'existing OS alias differs from the prior selected lower'
            printf '%s\n' "$expected" >"$TXN/alias-$i/prior-lower"
        else
            [[ ! -d $target || -z $(find "$target" -mindepth 1 -maxdepth 1 -print -quit) ]] || die 'occupied OS alias directory'
            touch "$TXN/alias-$i/was-absent"
        fi
    done
    stage=$(mktemp -d /run/opdbus-os-stage.XXXXXX)
    printf '%s\n' "$stage" >"$TXN/stage"
    mount_one "$stage" "$LIVE"
}
tx_mount_switch() {
    local dir=$TXN/alias-$1 target old stage
    target=$(cat "$dir/target"); stage=$(cat "$TXN/stage")
    if [[ ! -f $dir/was-absent ]]; then
        old=$(mktemp -d /run/opdbus-os-stage.XXXXXX)
        printf '%s\n' "$old" >"$dir/old"
        sync -f "$TXN"
        mount --move "$target" "$old"
    fi
    install -d -m 0755 "$target"
    mount --bind "$stage" "$target"
}
tx_mount_restore() {
    local dir target old failed=0 lower remounted=
    for dir in "$TXN"/alias-*; do
        [[ -f $dir/target ]] || continue
        target=$(cat "$dir/target"); old=
        [[ ! -f $dir/old ]] || old=$(cat "$dir/old")
        if [[ -n $old ]] && mountpoint -q "$old"; then
            if mountpoint -q "$target"; then
                lower=$(findmnt -rn -M "$target" -o OPTIONS)
                [[ $(findmnt -rn -M "$target" -o FSTYPE) == overlay && ,$lower, == *",lowerdir=$LIVE,"* ]] || { failed=1; continue; }
                umount "$target" || { failed=1; continue; }
            fi
            mount --move "$old" "$target" || failed=1
        elif [[ -f $dir/was-absent ]]; then
            if mountpoint -q "$target"; then umount "$target" || failed=1; fi
        elif [[ -f $dir/prior-lower ]]; then
            lower=$(cat "$dir/prior-lower")
            # Both aliases live under /run: a reboot during the switch removes
            # them. Mount the prior release again, once, and share it.
            if ! mountpoint -q "$target"; then
                if [[ -n $remounted ]]; then
                    install -d -m 0755 -- "$target" && mount --bind "$remounted" "$target" || { failed=1; continue; }
                else
                    ( mount_one "$target" "$lower" ) || { failed=1; continue; }
                    remounted=$target
                fi
            fi
            [[ $(findmnt -rn -M "$target" -o FSTYPE) == overlay && ,$(findmnt -rn -M "$target" -o OPTIONS), == *",lowerdir=$lower,"* ]] || failed=1
        fi
    done
    return "$failed"
}
tx_quiesce_owners() {
    local mode=${1:-all} dir failed=0
    if [[ $mode == all ]]; then
        touch "$TXN/fuse-attempted"; sync -f "$TXN"
        for dir in "$TXN"/fuse-*; do
            [[ -f $dir/service && ! -f $dir/admin-down ]] || continue
            "$ACT_SV" -w "$ACT_RESTART_WAIT" down "$(cat "$dir/service")" </dev/null || failed=1
        done
    fi
    touch "$TXN/services-attempted"; sync -f "$TXN"
    # The adapter depends on the bridge's login-owner socket. Stop ingress
    # before quiescing its owner so no newly accepted carrier can be orphaned.
    browser_route_tx_quiesce || failed=1
    for dir in "$TXN"/service-*; do
        [[ -f $dir/service ]] || continue
        tx_stop_service "$ACT_ENABLED_DIR/$(cat "$dir/service")" || failed=1
    done
    return "$failed"
}
# tx_stop_service <path>: TERM within the restart bound; a service that
# ignores TERM (release 480's bridge did, blocking deploy 482) is sent KILL
# while runsv already wants it down, so it stays down for the swap.
tx_stop_service() {
    "$ACT_SV" -w "$ACT_RESTART_WAIT" down "$1" </dev/null && return 0
    "$ACT_SV" kill "$1" </dev/null || return 1
    "$ACT_SV" -w 15 down "$1" </dev/null && return 0
    tx_release_own_fuse "$(cat "$1/supervise/pid")" || return 1
    "$ACT_SV" -w 15 down "$1" </dev/null
}
# tx_release_own_fuse <pid>: a killed process that serves a FUSE mount cannot
# exit while one of its own threads waits for a reply from that mount (the
# bridge's graph refresh did, blocking the cbd28cd8 deploy). Abort only
# connections with a waiting request that no other process serves.
tx_release_own_fuse() {
    local pid=$1 own other conn aborted=1 root=/sys/fs/fuse/connections
    [[ $pid =~ ^[1-9][0-9]*$ && $(ps -o stat= -p "$pid") == Z* ]] || return 1
    own=$(cat /proc/"$pid"/task/*/fdinfo/* 2>/dev/null | awk '$1=="fuse_connection:"{print $2}' | sort -u)
    for conn in $own; do
        [[ $conn =~ ^[0-9]+$ && -w $root/$conn/abort && $(cat "$root/$conn/waiting") != 0 ]] || continue
        other=$(grep -lsE "^fuse_connection:[[:space:]]+$conn\$" /proc/[0-9]*/fdinfo/* 2>/dev/null | grep -v "^/proc/$pid/" || true)
        [[ -z $other ]] || continue
        warn "pid $pid waits on its own FUSE connection $conn; aborting that connection"
        echo 1 >"$root/$conn/abort" && aborted=0
    done
    return "$aborted"
}
tx_restore_owners() {
    local dir svc path health view binary failed=0
    if [[ -f $TXN/plugin-bus-attempted ]]; then
        plugin_bus_install "$TXN/plugin-bus" || return 1
    fi
    # FUSE views first: op-grpc-bridge readiness waits on the host views, so
    # they are restored (catalog already restored by the caller) and verified
    # before any service restart.
    for dir in "$TXN"/fuse-*; do
        [[ -f $TXN/fuse-attempted ]] || break
        [[ -f $dir/conf ]] || continue
        svc=$(cat "$dir/service")
        if [[ -f $dir/admin-down ]]; then
            # Byte-for-byte conf restore only; the service stays down.
            cp -p "$dir/conf" "$svc/.conf.golden-restore" && mv -T "$svc/.conf.golden-restore" "$svc/conf" || failed=1
            continue
        fi
        view=${dir##*/fuse-}; binary=$(cat "$dir/binary")
        "$SCRIPT_DIR/fuse-swap.sh" "$svc" "$view" "$binary" --restore "$dir/conf" "$dir/identity.json" || failed=1
    done
    for dir in "$TXN"/service-*; do
        [[ -f $TXN/services-attempted ]] || break
        [[ -f $dir/service ]] || continue
        svc=$(cat "$dir/service"); path=$(cat "$dir/path"); health=$(cat "$dir/health")
        if [[ -f $dir/link ]]; then act_flip "$path" "$(cat "$dir/link")" || { failed=1; continue; }
        elif [[ -f $dir/binary ]]; then cp -p "$dir/binary" "$path.golden-restore" && mv -T "$path.golden-restore" "$path" || { failed=1; continue; }
        else rm -f -- "$path" || { failed=1; continue; }; fi
        if [[ $svc == op-grpc-bridge ]] && ! act_fuse_views_ready; then
            warn 'host FUSE views are not up; restarting op-grpc-bridge anyway, restore stays incomplete'
            failed=1
        fi
        if ! "$ACT_SV" -w "$(act_restart_wait "$svc")" restart "$ACT_ENABLED_DIR/$svc" </dev/null || ! act_healthy "$svc" "$health"; then failed=1; fi
    done
    browser_route_tx_restore || failed=1
    while read -r bin _; do
        [[ -f $TXN/services-attempted && -f $TXN/$bin/path ]] || continue
        path=$(cat "$TXN/$bin/path")
        if [[ -f $TXN/$bin/link ]]; then act_flip "$path" "$(cat "$TXN/$bin/link")" || failed=1
        elif [[ -f $TXN/$bin/absent ]]; then rm -f -- "$path" || failed=1; fi
    done < <(act_projections)
    if [[ -f $TXN/services-attempted && -f $TXN/ui/path ]]; then
        path=$(cat "$TXN/ui/path")
        if [[ -f $TXN/ui/link ]]; then
            act_flip "$path" "$(cat "$TXN/ui/link")" || failed=1
        elif [[ -d $TXN/ui/tree ]]; then
            install -d -m 0755 -- "$path"
            rm -rf -- "$path"
            mkdir -p -- "$path"
            cp -a -- "$TXN/ui/tree/." "$path/" || failed=1
        elif [[ -f $TXN/ui/absent ]]; then
            rm -rf -- "$path" || failed=1
        fi
    fi
    return "$failed"
}
tx_restore_file() {
    local backup=$1 target=$2
    if [[ -f $backup ]]; then
        cp -p "$backup" "$target.golden-restore" && sync -f "$target.golden-restore" && mv -T "$target.golden-restore" "$target" && sync -f "$(dirname "$target")"
    elif [[ -f $backup.absent ]]; then rm -f -- "$target"; fi
}
tx_mount_cleanup() {
    local file path
    for file in "$TXN/stage" "$TXN"/alias-*/old; do
        [[ -f $file ]] || continue
        path=$(cat "$file")
        if mountpoint -q "$path"; then umount "$path" || { warn "retained previous mount: $path"; continue; }; fi
        rmdir "$path" 2>/dev/null || true
    done
}
tx_restore() {
    local failed=0 TX_PROJECTION_PENDING=0
    tx_phase restoring
    if [[ -f $TXN/services-attempted || -f $TXN/catalog-attempted || -f $TXN/fuse-attempted ]]; then
        # Never restart an old executable/FUSE against a new or unknown catalog.
        if ! tx_quiesce_owners all || ! tx_catalog_restore; then
            tx_phase rollback-incomplete
            warn "catalog restore/quiescence incomplete; no old restart attempted, retain $TXN and run recover --apply"
            return 1
        fi
    fi
    tx_mount_restore || failed=1
    tx_restore_owners || failed=1
    # Guest mount owners need the restored bus and bridge before restarting.
    if [[ -f $TXN/catalog-attempted && $failed == 0 ]]; then
        catalog_rebind_containers || failed=1
    fi
    tx_restore_file "$TXN/state.before" "$STATE" || failed=1
    tx_restore_file "$TXN/ledger.before" "$ACT_LEDGER" || failed=1
    if ((failed)) || ! tx_finish_owners rolled-back; then
        tx_phase rollback-incomplete; warn "restore incomplete; retain $TXN and run recover --apply"; return 1
    fi
    tx_mount_cleanup
}
deploy_candidate() (
    set -Eeuo pipefail
    local TX_PROJECTION_PENDING=0
    require_lifecycle_lock
    assert_no_cargo
    tx_no_pending
    [[ -f $CANDIDATE_STATE && -f $STATE ]] || die 'candidate and prior boot selection are required'
    ACT_STATE=$CANDIDATE_STATE
    LIVE=$(jq -er .live.path "$CANDIDATE_STATE")
    require_readonly_release "$LIVE"
    verify_release_inputs "$LIVE"
    if [[ ${1:-} == rollback ]]; then act_check_projected_binaries historical; else act_check_projected_binaries current; fi
    # Only the supported reverse-slot transition can stage a historical UI.
    # Recovery verifies its retained receipt and never enters here.
    [[ ${1:-} == rollback ]] || ui_require_current_ui "$LIVE"
    tx_validate_catalog
    [[ ${1:-} == rollback ]] || record_stage
    TXN=$(mktemp -d "$ROOT/golden-transition.XXXXXX")
    chmod 0700 "$TXN"
    cp -p "$STATE" "$TXN/state.before"
    if [[ -f $ACT_LEDGER ]]; then cp -p "$ACT_LEDGER" "$TXN/ledger.before"; else touch "$TXN/ledger.before.absent"; fi
    cp -p "$CANDIDATE_STATE" "$TXN/candidate.json"
    cp -p "$ROOT/golden-catalog-before.json" "$TXN/catalog-selection.json"
    ACT_STATE=$TXN/candidate.json
    browser_route_tx_snapshot
    tx_snapshot_owners
    plugin_bus_snapshot
    # plugin_bus_snapshot authenticates this prior transaction against the
    # ledger and the rollback target before selecting its saved launchers.
    if [[ ${1:-} == rollback && ${PLUGIN_BUS_CANDIDATE:-} == "$ROOT"/golden-transition.*/plugin-bus &&
        -f $PLUGIN_BUS_CANDIDATE/bus-absent && ! -L $PLUGIN_BUS_CANDIDATE/bus-absent &&
        -f ${PLUGIN_BUS_CANDIDATE%/*}/plugin-bus-attempted ]]; then
        touch "$TXN/reverse-bus-migration"
    fi
    sync -f "$TXN"
    tx_phase prepared
    committed=0
    finish_transition() {
        local rc=$?
        trap - EXIT HUP INT TERM
        if [[ $committed != 1 ]]; then tx_restore || rc=2; fi
        exit "$rc"
    }
    trap finish_transition EXIT
    trap 'exit 130' HUP INT TERM
    tx_phase overlay-staging
    tx_mount_prepare
    tx_phase quiescing
    tx_quiesce_owners services
    tx_phase catalog-publication
    touch "$TXN/catalog-attempted"; sync -f "$TXN"
    tx_catalog_publish
    tx_phase services
    touch "$TXN/services-attempted"; sync -f "$TXN"
    if [[ -d $TXN/plugin-bus ]]; then
        touch "$TXN/plugin-bus-attempted"; sync -f "$TXN"
        plugin_bus_install "$PLUGIN_BUS_CANDIDATE" "$PLUGIN_BUS_CANDIDATE_BOOT" || die 'session bus or bridge launcher installation failed'
    fi
    do_activate
    if [[ -d $TXN/plugin-bus ]]; then
        act_ledger_put .plugin_bus_transaction "$(jq -nc --arg path "$TXN" '$path')"
    fi
    tx_phase aliases
    tx_mount_switch 0
    tx_mount_switch 1
    tx_phase fuse
    touch "$TXN/fuse-attempted"; sync -f "$TXN"
    do_activate_fuse
    tx_phase container-catalogs
    catalog_rebind_containers || die 'container catalog mounts not all re-attached; rolling back'
    tx_phase publishing
    tx_finish_owners committed
    committed=1
    tx_mount_cleanup
    # Retention runs only after commit; a failure here never undoes the release.
    prune_releases || warn 'release retention failed; rerun golden.sh --apply prune'
    prune_catalog_befores || warn 'catalog-before retention failed; rerun golden.sh --apply prune'
)
# Plan inputs are fixed filenames in the pinned working directory. Do not follow
# a replacement symlink at open, and never emit raw journal or state contents.
tx_plan_json() {
    local file=$1; shift
    [[ ! -L $file && -f $file && -r $file ]] || die "cannot read $file (permission denied, not a regular file, or symlink)"
    dd if="$file" iflag=nofollow,nonblock status=none | jq -ser "$@" 2>/dev/null
}

tx_plan_pins() {
    local file=$1 role=$2 rows slot id path label
    rows=$(tx_plan_json "$file" --arg role "$role" '
      def pin($slot):
        if (.path|type) != "string" or (.path|test("[[:cntrl:]]")) then error("path") else . end
        | (.id | if . == null then "unrecorded" else tostring end) as $id
        | (if $id == "unrecorded" then $id
           elif ($id|test("\\A[0-9]+\\z")|not) then error("id")
           elif (.commit|type) == "string" and (.commit|test("\\A[0-9a-f]{40}\\z"))
             then .commit[:12] + "-" + $id
           else "subvolume:" + $id end) as $release
        | [$slot,$release,.path] | join("\t");
      select(length == 1) | .[0] | (.live | pin("live")),
        (if $role == "prior" then
            if .rollback == null then "rollback\t-\t-" else .rollback | pin("rollback") end
         else empty end)') || die "cannot identify $role selection: malformed or unreadable $file"
    while IFS=$'\t' read -r slot id path; do
        if [[ $slot == rollback && $id == - ]]; then
            printf '  prior rollback slot: none recorded\n'
        else
            (release_path "$path") 2>/dev/null || die "noncanonical $role release path in $file"
            case $role:$slot in
                prior:live) label='prior boot selection' ;;
                prior:rollback) label='prior rollback slot' ;;
                candidate:live) label='candidate for verification' ;;
            esac
            printf '  %s: id=%s path=%s\n' "$label" "$id" "$path"
        fi
    done <<<"$rows"
}

plan_recover() (
    local journal=golden-transaction.json record phase dir prior candidate scope
    [[ $(realpath -e -- "$ROOT") == "$ROOT" ]] && cd -P -- "$ROOT" && [[ $PWD == "$ROOT" && -r . && -x . ]] ||
        die 'cannot inspect Golden root (check path, symlinks and permissions)'
    if [[ ! -L $journal && ! -e $journal ]]; then log 'no pending recovery'; return; fi
    record=$(tx_plan_json "$journal" --arg root "$ROOT" '
      select(length == 1) | .[0] |
      if .phase == "committed" or .phase == "rolled-back" then
        if .pending_projection=="awaiting-first-guest" then "projection-pending" else .phase end
      else select(.version == 1 and .candidate_state == ($root + "/golden-candidate.json"))
        | (.transaction_dir | select(startswith($root + "/")) | ltrimstr($root + "/")
           | select(test("\\Agolden-transition\\.[a-zA-Z0-9]+\\z"))) as $dir
        | [.phase | select(test("\\A[a-z-]+\\z"))] + [$dir] | join("\t")
      end') || die 'malformed or unreadable recovery journal'
    IFS=$'\t' read -r phase dir <<<"$record"
    case $phase in
        committed|rolled-back) log "no pending recovery (phase=$phase)"; return ;;
        projection-pending) would 'verify the selected host projector and real guest TLS readiness; no release switch'; return ;;
        prepared|overlay-staging|quiescing|catalog-publication|services|aliases|fuse|container-catalogs|publishing|restoring|rollback-incomplete) ;;
        *) die 'unknown recovery journal phase' ;;
    esac
    [[ ! -L $dir && -d $dir ]] && cd -P -- "./$dir" && [[ $PWD == "$ROOT/$dir" && -r . && -x . ]] ||
        die 'cannot inspect pinned transaction directory (check path, symlinks and permissions)'
    local marker
    for marker in projection-only state.before.absent; do
        [[ ! -L $marker && ( ! -e $marker || -f $marker ) ]] || die "invalid $marker marker"
    done
    if [[ -L state.before || -e state.before ]]; then
        [[ ! -e state.before.absent ]] || die 'conflicting prior boot state records'
        prior=$(tx_plan_pins state.before prior) || return 1
    elif [[ -f state.before.absent ]]; then
        prior='  prior boot selection: recorded absent; restore would remove boot state'
    else
        prior='  prior boot selection: unknown (state.before not saved)'
    fi
    candidate=$(tx_plan_pins candidate.json candidate) || return 1
    if [[ -f projection-only ]]; then scope='restore saved projection (opblob, op-chat-shell and admin-down FUSE pins)'
    else scope='restore saved transaction state and applicable catalog, overlay, service, UI and FUSE selections'; fi
    log "recovery plan: phase=$phase"
    printf '%s\n%s\n' "$prior" "$candidate"
    would "verify the candidate against its own read-only release inputs, then $scope; not activate the candidate"
    log 'release identity and UI provenance not verified by this plan'
)

# A completed host transition with deferred TLS needs only attestation.
# Never replay its restore path or manufacture a runit readiness receipt.
tx_resume_projection() {
    local phase=$1 state unit enabled pid part
    state=$TXN/candidate.json
    [[ $phase != rolled-back ]] || state=$TXN/state.before
    jq -e --slurpfile saved "$state" '.live==$saved[0].live' "$STATE" >/dev/null ||
        die 'selected release differs from the pending projection'
    require_readonly_release "$LIVE"
    br_use_context perspective-tls
    br_verify_release_provenance "$LIVE"
    unit=$(br_host_unit); enabled=$(br_enabled)
    br_validate_live_unit_shape "$unit" || die 'invalid projector unit'
    for part in run finish check log/run; do
        cmp -s -- "$unit/$part" "$LIVE$BR_RELEASE_UNIT/$part" || die 'projector unit differs from selected release'
    done
    pid=$(act_pid "$BR_SERVICE")
    br_wait_supervisor_ready "$enabled" && br_projector_pinned "$LIVE" "$pid" &&
        "$ACT_SV" -w "$ACT_RESTART_WAIT" check "$enabled" </dev/null &&
        br_projected_guest "$pid" && br_projector_pinned "$LIVE" "$pid" ||
        die 'TLS projection is still pending; require a real bridge-attested guest'
    tx_phase "$phase"
    log 'guest TLS projection verified; host selection unchanged'
}

do_recover() (
    if [[ $APPLY != 1 ]]; then plan_recover; return; fi
    local phase
    phase=$(jq -er '.phase' "$ROOT/golden-transaction.json")
    require_lifecycle_lock
    assert_no_cargo
    TXN=$(jq -er .transaction_dir "$ROOT/golden-transaction.json")
    [[ $TXN == "$ROOT/"golden-transition.* && $(realpath -e "$TXN") == "$TXN" ]] || die 'invalid recovery journal'
    if [[ $phase == committed || $phase == rolled-back ]]; then
        jq -e '.pending_projection=="awaiting-first-guest"' "$ROOT/golden-transaction.json" >/dev/null ||
            die 'no unfinished transition to recover'
        tx_resume_projection "$phase"
        return
    fi
    LIVE=$(jq -er .live.path "$TXN/candidate.json")
    ACT_STATE=$TXN/candidate.json
    require_readonly_release "$LIVE"
    verify_release_inputs "$LIVE"
    tx_restore
)
# Apply the binary projections (opblob, op-chat-shell) and admin-down FUSE pins to the CURRENT live
# release as its own journaled transition; no catalog, overlay or service swap.
do_project() (
    set -Eeuo pipefail
    if [[ $APPLY != 1 ]]; then
        would "journal and project $ACT_PREFIX$ACT_OPBLOB and $ACT_PREFIX$ACT_CHAT_SHELL onto the live release binaries"
        would 'pin administratively down FUSE views to the live 3tched-fs; never start them'
        return
    fi
    require_lifecycle_lock
    assert_no_cargo
    tx_no_pending
    [[ -f $STATE ]] || die 'no live boot selection'
    LIVE=$(jq -er .live.path "$STATE")
    ACT_STATE=$STATE
    require_readonly_release "$LIVE"
    verify_release_inputs "$LIVE"
    act_check_projected_binaries historical
    local rid
    rid=$(act_release_id) || die 'live state has no commit/id'
    [[ $(jq -r '.active.release // empty' "$ACT_LEDGER") == "$rid" ]] || die "activation ledger active release is not live $rid"
    TXN=$(mktemp -d "$ROOT/golden-transition.XXXXXX")
    chmod 0700 "$TXN"
    cp -p "$STATE" "$TXN/state.before"
    cp -p "$ACT_LEDGER" "$TXN/ledger.before"
    cp -p "$STATE" "$TXN/candidate.json"
    touch "$TXN/projection-only"
    ACT_STATE=$TXN/candidate.json
    tx_snapshot_owners projection
    sync -f "$TXN"
    tx_phase prepared
    committed=0
    finish_transition() {
        local rc=$?
        trap - EXIT HUP INT TERM
        if [[ $committed != 1 ]]; then tx_restore || rc=2; fi
        exit "$rc"
    }
    trap finish_transition EXIT
    trap 'exit 130' HUP INT TERM
    tx_phase services
    touch "$TXN/services-attempted"; sync -f "$TXN"
    act_project_binaries "$rid"
    tx_phase fuse
    touch "$TXN/fuse-attempted"; sync -f "$TXN"
    do_activate_fuse admin-down-only
    tx_phase committed
    committed=1
    log "projection committed for live release $rid; journal $TXN"
)
