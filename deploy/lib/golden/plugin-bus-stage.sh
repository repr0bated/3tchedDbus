# Sourced by golden.sh. The daemon, launcher and mount adapter are a single
# release input: never run a script from the mutable checkout during activation.
PLUGIN_BUS_STAGE=/opt/op-build/plugin-bus
PLUGIN_BUS_BOOT=boot-run/S96-run-mounts.stage1.sh
PLUGIN_BUS_FILES=(op-session-bus/run op-session-bus/check op-grpc-bridge/run op-grpc-bridge/check
    libexec-3tched/mount-3tchedfs-host-session "$PLUGIN_BUS_BOOT")
BRIDGE_POLICIES=(pam/op-dbus-elevate polkit/org.opdbus.v1.policy polkit/90-org.opdbus.v1.rules)

bridge_policy_target() {
    case $1 in
        pam/*) printf '%s/etc/pam.d/%s\n' "$ACT_PREFIX" "${1##*/}" ;;
        polkit/*.policy) printf '%s/usr/share/polkit-1/actions/%s\n' "$ACT_PREFIX" "${1##*/}" ;;
        polkit/*.rules) printf '%s/usr/share/polkit-1/rules.d/%s\n' "$ACT_PREFIX" "${1##*/}" ;;
        *) return 1 ;;
    esac
}

bridge_policy_file() {
    [[ -s $1 && -f $1 && $(realpath -e -- "$1") == "$1" &&
        $(stat -c %u:%g:%a:%h -- "$1") == 0:0:644:1 ]]
}

plugin_bus_script() {
    [[ -f $1 && ! -L $1 && $(realpath -e -- "$1") == "$1" && $(stat -c %u:%g:%a:%h -- "$1") == 0:0:755:1 ]]
}

plugin_bus_predates_boot_pin() {
    jq -e --arg boot "$PLUGIN_BUS_BOOT" '
      (.version // 1) == 1 and (.plugin_bus | type == "object" and (has($boot) | not))
    ' "$1" >/dev/null
}

# The pre-upgrade unit snapshot must belong to this exact rollback slot.
plugin_bus_prior_transaction() {
    local prior
    prior=$(jq -er '.active.plugin_bus_transaction | strings' "$TXN/ledger.before") || return 1
    [[ $prior == "$ROOT"/golden-transition.* && ${prior##*/} =~ ^golden-transition\.[a-zA-Z0-9]+$ &&
       $(realpath -e -- "$prior") == "$prior" && $(stat -c %u:%a "$prior") == 0:700 &&
       $(jq -er .live.path "$prior/state.before") == "$LIVE" ]] || return 1
    printf '%s\n' "$prior"
}

# This is an existing stage-1 owner, never a first install. Validate its
# canonical path and deployed mode before both journal capture and replacement.
plugin_bus_boot_owner() {
    local root=$ACT_PREFIX/etc/runit dir
    for dir in "$root" "$root/boot-run"; do
        [[ -d $dir && $(realpath -e -- "$dir") == "$dir" &&
            $(stat -c %u:%g:%a -- "$dir") == 0:0:755 ]] || return 1
    done
    plugin_bus_script "$root/$PLUGIN_BUS_BOOT"
}

plugin_bus_copy() {
    local src=$1 dest=$2 tmp
    tmp=$(mktemp "${dest%/*}/.golden-bus.XXXXXX") || return 1
    install -m "${3:-0755}" -- "$src" "$tmp" && mv -T -- "$tmp" "$dest" || { rm -f -- "$tmp"; return 1; }
}

plugin_bus_build() {
    local receipt=$WORK/opt/op-build/execution-receipt.json src dst file pins='{}' tmp
    [[ $APPLY == 1 ]] || { would 'stage session bus, bridge launcher and mount adapter'; return; }
    for file in "${PLUGIN_BUS_FILES[@]}"; do
        src=$SOURCE_REPO/deploy/runit/$file
        dst=$WORK$PLUGIN_BUS_STAGE/$file
        # Boot sources are stored as 0644; the deployed stage-1 owner is 0755.
        [[ -f $src && ( -x $src || $file == "$PLUGIN_BUS_BOOT" ) &&
            $(realpath -e -- "$src") == "$src" ]] || die "invalid release input: $file"
        br_prepare_contained_parent "$WORK" "$dst" || die "unsafe staging path: $dst"
        plugin_bus_copy "$src" "$dst"
        pins=$(jq -c --arg file "$file" --arg sha "$(act_sha "$dst")" '.[$file]=$sha' <<<"$pins")
    done
    for file in "${BRIDGE_POLICIES[@]}"; do
        src=$SOURCE_REPO/deploy/$file
        dst=$WORK$PLUGIN_BUS_STAGE/$file
        [[ -s $src && -f $src && $(realpath -e -- "$src") == "$src" ]] || die "invalid policy: $file"
        br_prepare_contained_parent "$WORK" "$dst" || die "unsafe policy staging path: $dst"
        plugin_bus_copy "$src" "$dst" 0644
        pins=$(jq -c --arg file "$file" --arg sha "$(act_sha "$dst")" '.[$file]=$sha' <<<"$pins")
    done
    tmp=$(mktemp "$WORK/opt/op-build/.execution-receipt.XXXXXX")
    jq --argjson pins "$pins" '.plugin_bus=$pins' "$receipt" >"$tmp"
    sync -f "$tmp"; mv -T -- "$tmp" "$receipt"; sync -f "$WORK/opt/op-build"
}

plugin_bus_verify() {
    local root=$1 source=${2:-} receipt=$1/opt/op-build/execution-receipt.json file path sha
    if ! jq -e 'has("plugin_bus")' "$receipt" >/dev/null; then
        # Historical releases carry no launcher pin; they can only recover
        # through their own journal, not by inheriting the new launcher.
        [[ -z $source || ! -e $source/deploy/runit/op-session-bus/run ]] || die 'missing session bus receipt'
        return 0
    fi
    for file in "${PLUGIN_BUS_FILES[@]}"; do
        path=$root$PLUGIN_BUS_STAGE/$file
        if [[ $file == "$PLUGIN_BUS_BOOT" && -z $source && ! -e $path && ! -L $path ]] &&
           plugin_bus_predates_boot_pin "$receipt"; then
            continue
        fi
        plugin_bus_script "$path" || die "unsafe release script: $file"
        sha=$(jq -er --arg file "$file" '.plugin_bus[$file]' "$receipt") || die "missing script pin: $file"
        [[ $(act_sha "$path") == "$sha" ]] || die "release script changed: $file"
        [[ -z $source ]] || cmp -s -- "$source/deploy/runit/$file" "$path" || die "script source changed: $file"
    done
    # Older snapshots lack the entire group. Never accept partial policy pins.
    if [[ -z $source && ! -e $root$PLUGIN_BUS_STAGE/pam && ! -e $root$PLUGIN_BUS_STAGE/polkit ]] &&
        jq -e '.plugin_bus | keys | all(test("^(pam|polkit)/") | not)' "$receipt" >/dev/null; then
        return 0
    fi
    for file in "${BRIDGE_POLICIES[@]}"; do
        path=$root$PLUGIN_BUS_STAGE/$file
        bridge_policy_file "$path" || die "unsafe release policy: $file"
        sha=$(jq -er --arg file "$file" '.plugin_bus[$file]' "$receipt") || die "missing policy pin: $file"
        [[ $(act_sha "$path") == "$sha" ]] || die "release policy changed: $file"
        [[ -z $source ]] || cmp -s -- "$source/deploy/$file" "$path" || die "policy source changed: $file"
    done
}

# The previous release owns installed policy. Refuse to overwrite site edits.
# For a rollback across first installation, select the authenticated journal
# that recorded which files were absent.
bridge_policy_snapshot() {
    local snapshot=$1 current file dest dir previous next prior
    current=$(jq -er .live.path "$TXN/state.before") || die 'missing active release'
    next=$PLUGIN_BUS_CANDIDATE
    if [[ ! -d $next/pam ]]; then
        [[ -d $current$PLUGIN_BUS_STAGE/pam ]] || return 0
        prior=$(plugin_bus_prior_transaction) || die 'missing prior policy journal'
        next=$prior/plugin-bus
    fi
    mkdir -m 0700 -- "$snapshot/pam" "$snapshot/polkit"
    printf '%s\n' "$next" >"$TXN/policy-source"
    for file in "${BRIDGE_POLICIES[@]}"; do
        dest=$(bridge_policy_target "$file")
        dir=${dest%/*}
        [[ -d $dir && $(realpath -e -- "$dir") == "$dir" && $(stat -c %u:%g:%a "$dir") == 0:0:755 ]] ||
            die "unsafe policy directory: $dir"
        previous=$current$PLUGIN_BUS_STAGE/$file
        if [[ -e $dest || -L $dest ]]; then
            bridge_policy_file "$dest" && bridge_policy_file "$previous" && cmp -s -- "$dest" "$previous" ||
                die "refusing unmanaged or changed host policy: $file"
            cp -p -- "$dest" "$snapshot/$file"
        else
            bridge_policy_file "$next/$file" || die "missing staged policy: $file"
            act_sha "$next/$file" >"$snapshot/$file.absent"
        fi
    done
}

bridge_policy_install() {
    local source=$1 file dest other
    [[ -f $TXN/policy-source ]] || return 0
    other=$TXN/plugin-bus
    if [[ $source == "$other" ]]; then
        other=$(<"$TXN/policy-source")
    else
        source=$(<"$TXN/policy-source")
    fi
    for file in "${BRIDGE_POLICIES[@]}"; do
        dest=$(bridge_policy_target "$file") || return 1
        if [[ -e $dest || -L $dest ]]; then
            bridge_policy_file "$dest" || return 1
            cmp -s -- "$source/$file" "$dest" && continue
            cmp -s -- "$other/$file" "$dest" || return 1
        fi
        if [[ -f $source/$file.absent ]]; then
            [[ -e $dest ]] || continue
            [[ $(act_sha "$dest") == "$(<"$source/$file.absent")" ]] || return 1
            unlink -- "$dest" || return 1
        else
            bridge_policy_file "$source/$file" || return 1
            plugin_bus_copy "$source/$file" "$dest" 0644 || return 1
            bridge_policy_file "$dest" && cmp -s -- "$source/$file" "$dest" || return 1
        fi
        sync -f "${dest%/*}" || return 1
    done
}

# Never cut the bridge out from under a running identity whose only transport
# belongs to the previous release. Presence of an additional disk is not proof
# that the guest's client was upgraded. Do not edit guest devices here.
plugin_bus_preflight() {
    local unsupported=${1:-/run/opdbus/lungs}
    catalog_native_inventory | jq -e --arg old "$unsupported" '
        def under($p): . == $p or startswith($p + "/");
        def incompatible:
            .type == "disk" and
            any([(.source // ""), (.path // "")][]; under($old) or under($old | sub("^/run/"; "/run/mounts/")));
        type == "array" and all(.[];
            (.status | type == "string") and
            (.status != "Running" or
                ((.expanded_devices | type == "object") and all(.expanded_devices[]; incompatible | not))))
    ' >/dev/null || die 'guest transport preflight failed; coordinate approved guest migration before switching the bridge'
}
plugin_bus_snapshot() {
    local BR_SERVICE=op-session-bus snapshot=$TXN/plugin-bus prior enabled unit bridge part
    local receipt=$LIVE/opt/op-build/execution-receipt.json
    PLUGIN_BUS_CANDIDATE_BOOT=
    [[ -f $receipt ]] || return 0
    if jq -e 'has("plugin_bus")' "$receipt" >/dev/null; then
        plugin_bus_preflight
        PLUGIN_BUS_CANDIDATE=$LIVE$PLUGIN_BUS_STAGE
        if plugin_bus_predates_boot_pin "$receipt"; then
            prior=$(plugin_bus_prior_transaction) || die 'no boot owner journal for the selected legacy release'
            PLUGIN_BUS_CANDIDATE_BOOT=$prior/plugin-bus/$PLUGIN_BUS_BOOT
        fi
        if [[ -f $TXN/fuse-3tchedFS/identity.json ]]; then
            # Verify the exact selectors against the currently mounted owner
            # before interrupting service. Never bootstrap them from metadata.
            local selector
            for selector in /etc/op-dbus/human-session /etc/op-dbus/human-call-owner-uid; do
                [[ -f $selector && $(realpath -e -- "$selector") == "$selector" &&
                    $(stat -c %u:%g:%a:%h -- "$selector") =~ ^0:0:[46]00:1$ ]] || die 'protected host selectors required'
            done
            timeout 10 jq -e --rawfile session /etc/op-dbus/human-session --rawfile uid /etc/op-dbus/human-call-owner-uid '
                .mount_identity.kind == "host_session" and .mount_identity.session == ($session | rtrimstr("\n")) and
                (.local_call_owner_uid | tostring) == ($uid | rtrimstr("\n"))
            ' /run/mounts/3tchedFS/.3tchedfs.json >/dev/null || die 'host selectors do not match the mounted owner'
        fi
        command -v dbus-daemon >/dev/null && command -v busctl >/dev/null || die 'shared bus requires dbus-daemon and busctl'
    elif [[ -f $TXN/ledger.before ]] && prior=$(jq -er '.active.plugin_bus_transaction // empty' "$TXN/ledger.before"); then
        prior=$(plugin_bus_prior_transaction) || die 'rollback launcher journal does not match the selected release'
        PLUGIN_BUS_CANDIDATE=$prior/plugin-bus
        plugin_bus_preflight /run/opdbus/bus
    else
        return 0
    fi
    grep -qxF op-grpc-bridge "$TXN"/service-*/service || die 'shared bus activation requires the enabled bridge owner'
    bridge=$(realpath -e -- "$ACT_ENABLED_DIR/op-grpc-bridge")
    [[ $bridge == "$ACT_SV_DIR/op-grpc-bridge" && $(stat -c %u:%g:%a "$bridge") == 0:0:755 ]] || die 'unexpected active bridge directory'
    plugin_bus_boot_owner || die 'unsafe or missing runit stage-1 mount owner'
    PLUGIN_BUS_CANDIDATE_BOOT=${PLUGIN_BUS_CANDIDATE_BOOT:-$PLUGIN_BUS_CANDIDATE/$PLUGIN_BUS_BOOT}
    plugin_bus_script "$PLUGIN_BUS_CANDIDATE_BOOT" || die 'missing release or rollback boot owner'
    mkdir -m 0700 -- "$snapshot" "$snapshot/op-grpc-bridge" "$snapshot/boot-run"
    bridge_policy_snapshot "$snapshot"
    cp -p -- "$ACT_PREFIX/etc/runit/$PLUGIN_BUS_BOOT" "$snapshot/$PLUGIN_BUS_BOOT"
    for part in run check; do
        plugin_bus_script "$bridge/$part" || die "unsafe prior bridge $part"
        cp -p -- "$bridge/$part" "$snapshot/op-grpc-bridge/$part"
    done
    enabled=$(br_enabled); unit=$(br_host_unit)
    if [[ ! -e $enabled && ! -L $enabled && ! -e $unit && ! -L $unit ]]; then
        touch "$snapshot/bus-absent"
    else
        [[ -L $enabled && $(readlink -- "$enabled") == "$unit" && ! -e $unit/down && ! -L $unit/down &&
            $(stat -c %u:%g:%a "$unit") == 0:0:755 && -n $(act_pid "$BR_SERVICE") ]] || die 'refusing foreign or disabled session bus'
        mkdir -m 0700 -- "$snapshot/op-session-bus"
        for part in run check; do
            plugin_bus_script "$unit/$part" || die "unsafe session bus $part"
            cp -p -- "$unit/$part" "$snapshot/op-session-bus/$part"
        done
    fi
}

# Called with the bridge quiesced, for both forward installation and recovery.
plugin_bus_install() {
    local BR_SERVICE=op-session-bus source=$1 boot=${2:-$1/$PLUGIN_BUS_BOOT} enabled unit bridge part
    enabled=$(br_enabled); unit=$(br_host_unit)
    bridge=$(realpath -e -- "$ACT_ENABLED_DIR/op-grpc-bridge") || return 1
    [[ $bridge == "$ACT_SV_DIR/op-grpc-bridge" ]] || return 1
    plugin_bus_boot_owner && plugin_bus_script "$boot" || return 1
    bridge_policy_install "$source" || return 1
    plugin_bus_copy "$boot" "$ACT_PREFIX/etc/runit/$PLUGIN_BUS_BOOT" || return 1
    sync -f "$ACT_PREFIX/etc/runit/boot-run" || return 1
    for part in run check; do
        plugin_bus_script "$source/op-grpc-bridge/$part" || return 1
        plugin_bus_copy "$source/op-grpc-bridge/$part" "$bridge/$part" || return 1
    done
    sync -f "$bridge" || return 1
    if [[ -f $source/bus-absent ]]; then
        br_disable_live || return 1
        [[ ! -e $unit && ! -L $unit ]] && return 0
        [[ -d $unit && ! -L $unit && $(realpath -e "$unit") == "$unit" ]] || return 1
        mountpoint -q "$unit" && return 1
        # The bus has no logger/finish script. Remove only the two installed
        # files and runsv's detached control directory, never a foreign unit.
        if [[ -d $unit/supervise && ! -L $unit/supervise ]]; then
            mountpoint -q "$unit/supervise" && return 1
            rm -f -- "$unit"/supervise/{control,lock,ok,pid,stat,status} || return 1
            rmdir -- "$unit/supervise" || return 1
        fi
        rm -f -- "$unit/run" "$unit/check" && rmdir -- "$unit"
        return
    fi
    br_prepare_sv_root || return 1
    [[ ! -L $unit ]] || return 1
    if [[ ! -e $unit ]]; then mkdir -m 0755 -- "$unit" || return 1; fi
    if ! cmp -s -- "$source/op-session-bus/run" "$unit/run" || ! cmp -s -- "$source/op-session-bus/check" "$unit/check"; then
        if [[ -L $enabled ]]; then tx_stop_service "$enabled" || return 1; fi
        for part in run check; do
            plugin_bus_script "$source/op-session-bus/$part" || return 1
            plugin_bus_copy "$source/op-session-bus/$part" "$unit/$part" || return 1
        done
        sync -f "$unit" || return 1
    fi
    br_enable_live && br_wait_ready "$enabled"
}
