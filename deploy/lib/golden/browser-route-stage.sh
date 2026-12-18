# Sourced by golden.sh. These root-executed services need a complete
# first-install/update/retirement transaction because ordinary activation only
# flips binaries for already-enabled services. Each context uses the same
# descriptor-bounded unit lifecycle and same-receipt provenance contract.

br_contexts() { printf '%s\n' browser-route perspective-tls; }
br_restore_contexts() { printf '%s\n' perspective-tls browser-route; }
br_use_context() {
    case $1 in
        browser-route)
            BR_SERVICE=op-browser-route-adapter
            BR_BINARY=op-browser-route-adapter
            BR_INSTALL_PATH=/usr/local/libexec/op-dbus/bin/op-browser-route-adapter
            BR_SOURCE_REL=deploy/runit/op-browser-route-adapter
            BR_RELEASE_UNIT=/usr/local/libexec/op-dbus/sv/op-browser-route-adapter
            BR_RECEIPT_KEY=browser_route_adapter
            BR_SNAPSHOT=browser-route-adapter
            ;;
        perspective-tls)
            BR_SERVICE=op-perspective-tls-projector
            BR_BINARY=op-perspective-tls-projector
            BR_INSTALL_PATH=/usr/local/libexec/op-dbus/bin/op-perspective-tls-projector
            BR_SOURCE_REL=deploy/runit/op-perspective-tls-projector
            BR_RELEASE_UNIT=/usr/local/libexec/op-dbus/sv/op-perspective-tls-projector
            BR_RECEIPT_KEY=perspective_tls_projector
            BR_SNAPSHOT=perspective-tls-projector
            ;;
        *) die "unknown root service context: $1" ;;
    esac
}
br_use_context browser-route

br_host_sv_root() {
    printf '%s' "${GOLDEN_BROWSER_ROUTE_SV_DIR:-${ACT_PREFIX:-}/etc/runit/sv}"
}
br_host_unit() { printf '%s/%s' "$(br_host_sv_root)" "$BR_SERVICE"; }
br_enabled() { printf '%s/%s' "$ACT_ENABLED_DIR" "$BR_SERVICE"; }
br_binary_path() { printf '%s%s' "${ACT_PREFIX:-}" "$BR_INSTALL_PATH"; }
br_candidate_unit() { printf '%s%s' "$(act_live_os)" "$BR_RELEASE_UNIT"; }
br_candidate_declaration() {
    printf '%s/usr/share/op-dbus/etc/opdbus/enabled-services' "$(act_live_os)"
}
br_unit_stage() { printf '%s/.%s.golden-stage' "$(br_host_sv_root)" "$BR_SERVICE"; }
br_enable_stage() { printf '%s/.%s.golden-enable' "$ACT_ENABLED_DIR" "$BR_SERVICE"; }

br_log_dir_is_contained() {
    local unit=$1 unit_real log_real
    [[ -d $unit && ! -L $unit && -d $unit/log && ! -L $unit/log ]] || return 1
    mountpoint -q -- "$unit/log" && return 1
    unit_real=$(realpath -e -- "$unit") || return 1
    log_real=$(realpath -e -- "$unit/log") || return 1
    [[ $log_real == "$unit_real/log" ]]
}

br_run_exec_is_exact() {
    local run=$1
    awk -v expected="exec $BR_INSTALL_PATH" '
        /^[[:space:]]*(#|$)/ { next }
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            last = line
        }
        END { exit !(last == expected) }
    ' "$run"
}

br_validate_unit() {
    local unit=$1 entry relative
    [[ -d $unit && ! -L $unit ]] || return 1
    br_log_dir_is_contained "$unit" || return 1
    for relative in run finish check log/run; do
        [[ -f $unit/$relative && ! -L $unit/$relative && -x $unit/$relative ]] || return 1
    done
    grep -qxF '# op-dbus-release: application' "$unit/run" || return 1
    br_run_exec_is_exact "$unit/run" || return 1
    while IFS= read -r -d '' entry; do
        relative=${entry#"$unit/"}
        case $relative in run|finish|check|log|log/run) ;; *) return 1 ;; esac
    done < <(find "$unit" -mindepth 1 -maxdepth 2 -print0)
}

br_validate_release_unit() {
    local unit=$1
    br_validate_unit "$unit" || return 1
    [[ $(stat -c %a -- "$unit") == 755 && $(stat -c %a -- "$unit/log") == 755 ]]
}

br_unit_sha256() {
    local unit=$1
    br_validate_unit "$unit" || return 1
    tar --sort=name --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner \
        -C "$unit" -cf - -- run finish check log/run | sha256sum | cut -d' ' -f1
}

br_declaration_count() {
    local declaration=$1
    [[ -f $declaration && ! -L $declaration ]] || return 1
    awk -v service="$BR_SERVICE" '
        /^[[:space:]]*(#|$)/ { next }
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == service) count++
        }
        END { print count + 0 }
    ' "$declaration"
}

br_candidate_mode() {
    local unit declaration binary count has_unit=0 has_declaration=0
    unit=$(br_candidate_unit)
    declaration=$(br_candidate_declaration)
    binary=$(act_artifact_dir)/$BR_BINARY
    if [[ -e $unit || -L $unit ]]; then
        [[ -d $unit && ! -L $unit ]] || die "invalid release unit path for $BR_SERVICE"
        has_unit=1
    fi
    if [[ -e $declaration || -L $declaration ]]; then
        [[ -f $declaration && ! -L $declaration ]] ||
            die "invalid enabled-services declaration in selected release"
        count=$(br_declaration_count "$declaration") || die 'cannot read enabled-services declaration'
        (( count <= 1 )) || die "$BR_SERVICE is declared more than once"
        [[ $count == 0 ]] || has_declaration=1
    fi
    if [[ $has_unit == 1 && $has_declaration == 1 ]]; then
        br_validate_release_unit "$unit" || die "invalid release unit for $BR_SERVICE"
        [[ -x $binary && ! -L $binary ]] || die "release binary missing: $binary"
        printf present
    elif [[ $has_unit == 0 && $has_declaration == 0 ]]; then
        # A retired binary may remain in an older workspace build. The lifecycle
        # declaration plus immutable unit, not executable inventory alone, owns
        # whether this service exists in a selected release.
        printf absent
    else
        die "$BR_SERVICE release unit and enabled declaration disagree"
    fi
}

br_record_on_receipt() {
    local receipt=$WORK/opt/op-build/execution-receipt.json
    local source_unit=$SOURCE_REPO/$BR_SOURCE_REL
    local release_unit=$WORK$BR_RELEASE_UNIT
    local source_declaration=$SOURCE_REPO/deploy/runit/enabled-services
    local release_declaration=$WORK/usr/share/op-dbus/etc/opdbus/enabled-services
    local artifact=$WORK$NATIVE_ARTIFACT_DIR/$BR_BINARY
    local source_sha release_sha declaration_sha artifact_sha artifact_pin digest tmp
    [[ -f $receipt && ! -L $receipt ]] || die "execution receipt required before $BR_SERVICE provenance"
    [[ $(jq -er '.source_digest | select(type=="string" and test("^[0-9a-f]{64}$"))' "$receipt") == \
        "$(source_digest "$SOURCE_REPO")" ]] ||
        die "source changed before $BR_SERVICE provenance was recorded"
    [[ $(br_declaration_count "$source_declaration") == 1 &&
        $(br_declaration_count "$release_declaration") == 1 ]] ||
        die "$BR_SERVICE must be declared exactly once in source and staged enabled-services"
    [[ $(stat -c %a -- "$release_declaration") == 644 ]] ||
        die 'staged enabled-services has unsafe metadata'
    source_sha=$(br_unit_sha256 "$source_unit") || die "invalid source $BR_SERVICE unit"
    br_validate_release_unit "$release_unit" || die "invalid staged $BR_SERVICE unit metadata"
    release_sha=$(br_unit_sha256 "$release_unit") || die "invalid staged $BR_SERVICE unit"
    [[ $source_sha == "$release_sha" ]] || die "staged $BR_SERVICE unit differs from source"
    declaration_sha=$(sha256sum "$source_declaration" | cut -d' ' -f1)
    [[ $(sha256sum "$release_declaration" | cut -d' ' -f1) == "$declaration_sha" ]] ||
        die 'staged enabled-services differs from source'
    [[ -f $artifact && ! -L $artifact && -x $artifact ]] ||
        die "$BR_SERVICE build artifact missing: $artifact"
    artifact_sha=$(sha256sum "$artifact" | cut -d' ' -f1)
    artifact_pin=$(jq -er --arg binary "$BR_BINARY" \
        '.artifacts[$binary] | select(type=="string" and test("^[0-9a-f]{64}$"))' "$receipt") ||
        die "$BR_SERVICE is absent from execution artifact provenance"
    [[ $artifact_pin == "$artifact_sha" ]] || die "$BR_SERVICE artifact changed after build receipt"
    jq -e --arg key "$BR_RECEIPT_KEY" '((.root_inputs // {}) | type) == "object" and
        ((.root_inputs // {}) | has($key) | not)' "$receipt" >/dev/null ||
        die "$BR_SERVICE provenance already exists or root_inputs is invalid"
    digest=$(jq -er .source_digest "$receipt")
    tmp=$(mktemp "$WORK/opt/op-build/.browser-route-receipt.XXXXXX")
    jq --arg key "$BR_RECEIPT_KEY" --arg service "$BR_SERVICE" --arg binary "$BR_BINARY" --arg artifact "$artifact_sha" \
        --arg install "$BR_INSTALL_PATH" --arg source_digest "$digest" \
        --arg unit_source "$BR_SOURCE_REL" --arg unit_release "$BR_RELEASE_UNIT" \
        --arg unit_sha "$release_sha" --arg declaration_source deploy/runit/enabled-services \
        --arg declaration_release /usr/share/op-dbus/etc/opdbus/enabled-services \
        --arg declaration_sha "$declaration_sha" '
        .root_inputs = ((.root_inputs // {}) + {($key):{
            version:1,service:$service,artifact_name:$binary,artifact_sha256:$artifact,
            install_path:$install,source_digest:$source_digest,
            unit_source_path:$unit_source,unit_release_path:$unit_release,unit_sha256:$unit_sha,
            declaration_source_path:$declaration_source,
            declaration_release_path:$declaration_release,
            declaration_sha256:$declaration_sha}})
    ' "$receipt" >"$tmp" || die "could not extend execution receipt for $BR_SERVICE"
    chown --reference="$receipt" "$tmp"
    chmod --reference="$receipt" "$tmp"
    sync -f "$tmp"
    mv -T -- "$tmp" "$receipt"
    sync -f "$WORK/opt/op-build"
}

br_verify_release_provenance() {
    local base=$1 receipt=$1/opt/op-build/execution-receipt.json
    local unit=$1$BR_RELEASE_UNIT
    local declaration=$1/usr/share/op-dbus/etc/opdbus/enabled-services
    local artifact=$1$NATIVE_ARTIFACT_DIR/$BR_BINARY
    local has_unit=0 declaration_count=0 extension_type unit_sha declaration_sha artifact_sha
    if [[ -e $unit || -L $unit ]]; then
        [[ -d $unit && ! -L $unit ]] || die "invalid release unit path for $BR_SERVICE"
        has_unit=1
    fi
    if [[ -e $declaration || -L $declaration ]]; then
        [[ -f $declaration && ! -L $declaration ]] ||
            die 'invalid enabled-services declaration in selected release'
        declaration_count=$(br_declaration_count "$declaration") ||
            die 'cannot read enabled-services declaration in selected release'
        (( declaration_count <= 1 )) || die "$BR_SERVICE is declared more than once"
    fi
    extension_type=$(jq -r --arg key "$BR_RECEIPT_KEY" '
        if ((.root_inputs // {}) | type) == "object" then
            if ((.root_inputs // {}) | has($key)) then
                (.root_inputs[$key] | type)
            else "absent" end
        else "invalid" end
    ' "$receipt") || die "invalid $BR_SERVICE receipt provenance"
    if [[ $has_unit == 0 && $declaration_count == 0 ]]; then
        [[ $extension_type == absent ]] ||
            die "$BR_SERVICE receipt provenance exists without release inputs"
        return 0
    fi
    [[ $has_unit == 1 && $declaration_count == 1 ]] ||
        die "$BR_SERVICE release unit and enabled declaration disagree"
    [[ $(stat -c %a -- "$declaration") == 644 ]] ||
        die "$BR_SERVICE enabled-services metadata differs from release contract"
    [[ $extension_type == object ]] || die "$BR_SERVICE release inputs are not receipted"
    br_validate_release_unit "$unit" || die "invalid release unit for $BR_SERVICE"
    [[ -f $artifact && ! -L $artifact && -x $artifact ]] ||
        die "release binary missing: $artifact"
    jq -e --arg key "$BR_RECEIPT_KEY" --arg service "$BR_SERVICE" --arg binary "$BR_BINARY" \
        --arg install "$BR_INSTALL_PATH" --arg unit_source "$BR_SOURCE_REL" \
        --arg unit_release "$BR_RELEASE_UNIT" --arg declaration_source deploy/runit/enabled-services \
        --arg declaration_release /usr/share/op-dbus/etc/opdbus/enabled-services '
        .root_inputs[$key] as $p |
        ($p | type) == "object" and
        (($p | keys | sort) == (["artifact_name","artifact_sha256","declaration_release_path",
            "declaration_sha256","declaration_source_path","install_path","service","source_digest",
            "unit_release_path","unit_sha256","unit_source_path","version"] | sort)) and
        $p.version == 1 and $p.service == $service and $p.artifact_name == $binary and
        $p.install_path == $install and $p.source_digest == .source_digest and
        $p.unit_source_path == $unit_source and $p.unit_release_path == $unit_release and
        $p.declaration_source_path == $declaration_source and
        $p.declaration_release_path == $declaration_release and
        ($p.artifact_sha256 | test("^[0-9a-f]{64}$")) and
        ($p.unit_sha256 | test("^[0-9a-f]{64}$")) and
        ($p.declaration_sha256 | test("^[0-9a-f]{64}$")) and
        .artifacts[$binary] == $p.artifact_sha256
    ' "$receipt" >/dev/null || die "invalid $BR_SERVICE root-input provenance"
    unit_sha=$(br_unit_sha256 "$unit") || die "cannot hash $BR_SERVICE release unit"
    declaration_sha=$(sha256sum "$declaration" | cut -d' ' -f1)
    artifact_sha=$(sha256sum "$artifact" | cut -d' ' -f1)
    [[ $unit_sha == "$(jq -er --arg key "$BR_RECEIPT_KEY" '.root_inputs[$key].unit_sha256' "$receipt")" &&
        $declaration_sha == "$(jq -er --arg key "$BR_RECEIPT_KEY" '.root_inputs[$key].declaration_sha256' "$receipt")" &&
        $artifact_sha == "$(jq -er --arg key "$BR_RECEIPT_KEY" '.root_inputs[$key].artifact_sha256' "$receipt")" ]] ||
        die "$BR_SERVICE release root inputs differ from execution receipt"
}

browser_route_verify_release_provenance() {
    local base=$1 context
    while IFS= read -r context; do
        br_use_context "$context"
        br_verify_release_provenance "$base"
    done < <(br_contexts)
    br_use_context browser-route
}

br_prepare_contained_parent() {
    local root=$1 target=$2 root_real parent relative current component mode
    [[ $root == /* && $target == "$root/"* && -d $root && ! -L $root ]] || return 1
    root_real=$(realpath -e -- "$root") || return 1
    [[ $root_real == "$root" ]] || return 1
    parent=${target%/*}
    relative=${parent#"$root"/}
    current=$root
    IFS=/ read -r -a components <<<"$relative"
    for component in "${components[@]}"; do
        [[ -n $component && $component != . && $component != .. ]] || return 1
        current=$current/$component
        if [[ -e $current || -L $current ]]; then
            [[ -d $current && ! -L $current ]] || return 1
            mountpoint -q -- "$current" && return 1
        else
            break
        fi
    done
    install -d -m 0755 -- "$parent" || return 1
    [[ $(realpath -e -- "$parent") == "$parent" && -d $parent && ! -L $parent ]] || return 1
    mountpoint -q -- "$parent" && return 1
    mode=$(stat -c %a -- "$parent") || return 1
    (( (8#$mode & 0022) == 0 ))
}

browser_route_stage_into_os() (
    local root=$1 source source_root destination destination_parent stage= relative
    local declaration_source declaration_destination declaration_stage=
    source_root=$(realpath -e -- "$SOURCE_REPO") || die 'cannot resolve source repository'
    [[ $source_root == "$SOURCE_REPO" && -d $source_root && ! -L $source_root ]] ||
        die 'source repository is not a canonical directory'
    source=$source_root/$BR_SOURCE_REL
    [[ $(realpath -e -- "$source") == "$source" ]] || die 'browser route source escapes repository'
    br_validate_unit "$source" || die "invalid browser route adapter unit: $source"
    declaration_source=$source_root/deploy/runit/enabled-services
    [[ $(realpath -e -- "$declaration_source") == "$declaration_source" &&
        -f $declaration_source && ! -L $declaration_source ]] ||
        die 'enabled-services source is not a regular file'
    destination=$root$BR_RELEASE_UNIT
    br_prepare_contained_parent "$root" "$destination" ||
        die 'browser route release destination is not contained'
    destination_parent=${destination%/*}
    stage=$(mktemp -d "$destination_parent/.$BR_SERVICE.XXXXXX")
    trap '[[ -z ${stage:-} || ! -e $stage ]] || find -P "$stage" -xdev -depth -delete; [[ -z ${declaration_stage:-} ]] || rm -f -- "$declaration_stage"' EXIT
    chmod 0755 -- "$stage"
    install -d -m 0755 -- "$stage/log"
    for relative in run finish check log/run; do
        install -m 0755 -- "$source/$relative" "$stage/$relative"
    done
    if [[ -e $destination || -L $destination ]]; then
        [[ -d $destination && ! -L $destination ]] || die 'invalid prior browser route release unit'
        mountpoint -q -- "$destination" && die 'browser route release unit is a mountpoint'
        br_validate_release_unit "$destination" || die 'prior browser route release unit is invalid'
        find -P "$destination" -xdev -depth -delete || die 'cannot remove prior browser route release unit'
    fi
    mv -T -- "$stage" "$destination"
    stage=
    br_validate_release_unit "$destination" || die 'staged browser route unit failed validation'
    declaration_destination=$root/usr/share/op-dbus/etc/opdbus/enabled-services
    br_prepare_contained_parent "$root" "$declaration_destination" ||
        die 'enabled-services release destination is not contained'
    [[ (! -e $declaration_destination && ! -L $declaration_destination) ||
        (-f $declaration_destination && ! -L $declaration_destination) ]] ||
        die 'invalid staged enabled-services destination'
    declaration_stage=$(mktemp "${declaration_destination%/*}/.enabled-services.XXXXXX")
    install -m 0644 -- "$declaration_source" "$declaration_stage"
    mv -T -- "$declaration_stage" "$declaration_destination"
    declaration_stage=
    log "staged $BR_SERVICE definition into $root$BR_RELEASE_UNIT"
)

do_browser_route_build() {
    local context
    [[ -n ${WORK:-} ]] || die 'browser route adapter build requires WORK'
    if [[ ${APPLY:-0} != 1 ]]; then
        while IFS= read -r context; do
            br_use_context "$context"
            would "stage $BR_SERVICE unit into build OS $WORK$BR_RELEASE_UNIT"
        done < <(br_contexts)
        br_use_context browser-route
        return
    fi
    while IFS= read -r context; do
        br_use_context "$context"
        browser_route_stage_into_os "$WORK"
        br_record_on_receipt
    done < <(br_contexts)
    br_use_context browser-route
}

br_validate_live_unit_members() {
    local unit=$1 entry relative
    [[ -d $unit && ! -L $unit ]] || return 1
    br_log_dir_is_contained "$unit" || return 1
    [[ ! -e $unit/down && ! -L $unit/down ]] ||
        [[ -f $unit/down && ! -L $unit/down ]] || return 1
    while IFS= read -r -d '' entry; do
        relative=${entry#"$unit/"}
        case $relative in
            run|finish|check|down|log|log/run|supervise|supervise/*|log/supervise|log/supervise/*) ;;
            *) return 1 ;;
        esac
    done < <(find "$unit" -mindepth 1 -print0)
}

br_validate_live_unit_shape() {
    local unit=$1 relative path mode
    br_validate_live_unit_members "$unit" || return 1
    for relative in run finish check log/run; do
        [[ -f $unit/$relative && ! -L $unit/$relative && -x $unit/$relative ]] || return 1
    done
    if [[ -z ${ACT_PREFIX:-} ]]; then
        for path in "$unit" "$unit/run" "$unit/finish" "$unit/check" "$unit/log" "$unit/log/run"; do
            [[ $(stat -c %u "$path") == 0 ]] || return 1
            mode=$(stat -c %a "$path")
            (( (8#$mode & 0022) == 0 )) || return 1
        done
    fi
}

br_tx_snapshot() {
    local snapshot=$TXN/$BR_SNAPSHOT unit enabled binary target relative status
    mkdir "$snapshot"
    br_candidate_mode >"$snapshot/candidate"
    unit=$(br_host_unit); enabled=$(br_enabled); binary=$(br_binary_path)
    printf '%s\n' "$unit" >"$snapshot/unit-path"
    printf '%s\n' "$enabled" >"$snapshot/enabled-path"
    printf '%s\n' "$binary" >"$snapshot/binary-path"

    if [[ -e $unit || -L $unit ]]; then
        br_validate_live_unit_shape "$unit" || die "unsupported prior $BR_SERVICE unit shape"
        touch "$snapshot/unit-present"
        install -d -m 0700 -- "$snapshot/unit/log"
        for relative in run finish check down log/run; do
            if [[ -f $unit/$relative && ! -L $unit/$relative ]]; then
                cp -a -- "$unit/$relative" "$snapshot/unit/$relative"
            fi
        done
        chown --reference="$unit/log" "$snapshot/unit/log"
        chmod --reference="$unit/log" "$snapshot/unit/log"
        touch -r "$unit/log" "$snapshot/unit/log"
        chown --reference="$unit" "$snapshot/unit"
        chmod --reference="$unit" "$snapshot/unit"
        touch -r "$unit" "$snapshot/unit"
    else
        touch "$snapshot/unit-absent"
    fi

    if [[ -L $enabled ]]; then
        target=$(readlink -- "$enabled")
        [[ $target == "$unit" ]] || die "$BR_SERVICE enabled link has an unexpected target"
        printf '%s\n' "$target" >"$snapshot/enabled-link"
        cp -a --no-dereference -- "$enabled" "$snapshot/enabled-symlink"
        status=$("$ACT_SV" status "$enabled" 2>/dev/null) || die "cannot read $BR_SERVICE runit state"
        case $status in run:*) touch "$snapshot/was-running" ;; down:*) touch "$snapshot/was-down" ;;
            *) die "invalid $BR_SERVICE runit state" ;; esac
    elif [[ -e $enabled ]]; then
        die "$BR_SERVICE enabled path is not a symlink"
    else
        touch "$snapshot/enabled-absent"
    fi

    if [[ -L $binary ]]; then
        readlink -- "$binary" >"$snapshot/binary-link"
    elif [[ -f $binary ]]; then
        cp -a -- "$binary" "$snapshot/binary-file"
    elif [[ -e $binary ]]; then
        die "$BR_SERVICE binary path has unsupported type"
    else
        touch "$snapshot/binary-absent"
    fi
    sync -f "$snapshot"
}

browser_route_tx_snapshot() {
    local context
    while IFS= read -r context; do
        br_use_context "$context"
        br_tx_snapshot
    done < <(br_contexts)
    br_use_context browser-route
}

br_cleanup_unit_stage() {
    local stage root mode
    stage=$(br_unit_stage); root=$(br_host_sv_root)
    [[ $stage == "$root/.$BR_SERVICE.golden-stage" && $stage == /* ]] || return 1
    [[ -e $root || -L $root ]] || return 0
    [[ -d $root && ! -L $root ]] || return 1
    [[ -n ${ACT_PREFIX:-} || $(stat -c %u "$root") == 0 ]] || return 1
    mode=$(stat -c %a "$root")
    (( (8#$mode & 0022) == 0 )) || return 1
    if [[ -e $stage || -L $stage ]]; then
        [[ -d $stage && ! -L $stage ]] || return 1
        mountpoint -q -- "$stage" && return 1
        find -P "$stage" -xdev -depth -delete || return 1
    fi
}

br_cleanup_enable_stage() {
    local stage unit target parent mode
    stage=$(br_enable_stage); unit=$(br_host_unit)
    [[ $stage == "$ACT_ENABLED_DIR/.$BR_SERVICE.golden-enable" && $stage == /* ]] || return 1
    parent=${stage%/*}
    [[ -e $parent || -L $parent ]] || return 0
    [[ -d $parent && ! -L $parent ]] || return 1
    [[ -n ${ACT_PREFIX:-} || $(stat -c %u "$parent") == 0 ]] || return 1
    mode=$(stat -c %a "$parent")
    (( (8#$mode & 0022) == 0 )) || return 1
    if [[ -L $stage ]]; then
        target=$(readlink -- "$stage") || return 1
        [[ $target == "$unit" ]] || return 1
        rm -- "$stage" || return 1
    elif [[ -e $stage ]]; then
        return 1
    fi
}

br_enable_live() {
    local preserved=${1:-} unit enabled stage
    unit=$(br_host_unit); enabled=$(br_enabled); stage=$(br_enable_stage)
    br_cleanup_enable_stage || return 1
    if [[ -L $enabled ]]; then
        [[ $(readlink -- "$enabled") == "$unit" ]] || return 1
        br_wait_supervisor_ready "$enabled" || return 1
        return 0
    elif [[ -e $enabled ]]; then
        return 1
    fi
    if [[ -n $preserved ]]; then
        [[ -L $preserved && $(readlink -- "$preserved") == "$unit" ]] || return 1
        cp -a --no-dereference -- "$preserved" "$stage" || return 1
    else
        ln -s -- "$unit" "$stage" || return 1
    fi
    mv -T -- "$stage" "$enabled" || return 1
    br_wait_supervisor_ready "$enabled" || return 1
}

br_wait_ready() {
    local enabled=$1
    br_wait_supervisor_ready "$enabled" || return 1
    "$ACT_SV" -w "$ACT_RESTART_WAIT" up "$enabled" </dev/null || return 1
    "$ACT_SV" -w "$ACT_RESTART_WAIT" check "$enabled" </dev/null || return 1
    act_healthy "$BR_SERVICE" stable:5
}

# Offline projection deferral is allowed only when no host by-container mounts
# are active and every local guest across all projects is Stopped. Legacy lungs
# guests additionally require a verified plugins-bus migration transaction.
br_offline_migration() {
    awk '$5 ~ "^/run/mounts/by-container/" { exit 1 }' /proc/self/mountinfo || return 1
    # The migration operates only on default. Other local projects must
    # also be quiescent; never infer a project from a missing JSON field.
    timeout 30 incus --force-local list --all-projects --format=json 2>/dev/null |
        jq -se 'length==1 and (.[0] | type=="array" and length>0 and
            all(.[]; .status=="Stopped" and (.type=="container" or .type=="virtual-machine")))' \
            >/dev/null 2>&1 || return 1
    local has_legacy
    has_legacy=$(timeout 30 incus --force-local --project default list --format=json 2>/dev/null |
        jq -r '
            def legacy: .expanded_devices | has("lungs") or any(.[];
                any([.source, .path][]; (. // "") | test("^/run/(mounts/)?opdbus/lungs(/|$)")));
            if type == "array" and any(.[]; legacy) then "yes" else "no" end
        ' 2>/dev/null) || return 1
    if [[ $has_legacy == no ]]; then
        return 0
    fi
    [[ -f $TXN/plugin-bus-attempted && ! -L $TXN/plugin-bus-attempted &&
        ( ( -f $TXN/plugin-bus/bus-absent && ! -L $TXN/plugin-bus/bus-absent ) ||
          ( -f $TXN/reverse-bus-migration && ! -L $TXN/reverse-bus-migration ) ) ]] || return 1
    timeout 30 incus --force-local --project default list --format=json 2>/dev/null |
        jq -se '
            def uuid: type == "string" and test("\\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\z");
            def legacy: .expanded_devices | has("lungs") or any(.[];
                any([.source, .path][]; (. // "") | test("^/run/(mounts/)?opdbus/lungs(/|$)")));
            def client:
                .type=="container" and .profiles==[] and .devices==.expanded_devices
                and (.name|test("\\A[A-Za-z0-9][A-Za-z0-9_-]{0,62}\\z"))
                and (.config["volatile.uuid"]|uuid) and (.config["user.opdbus.session_id"]|uuid)
                and (.devices|has("plugins-bus")|not)
                and (.devices.lungs as $d | ($d.readonly=="true" or $d.readonly=="false")
                    and $d=={type:"disk",source:"/run/opdbus/lungs",path:"/run/mounts/opdbus/lungs",
                             shift:"true",readonly:$d.readonly});
            length==1 and (.[0] | type=="array" and
                all(.[]; .status=="Stopped" and (.type=="container" or .type=="virtual-machine")
                    and (.expanded_devices|type=="object")) and
                any(.[]; legacy) and all(.[] | select(legacy); client))
        ' >/dev/null 2>&1
}

br_projector_pinned() {
    local release=$1 pid=$2 binary expected
    binary=$(br_binary_path) || return 1
    expected=$(jq -er --arg name "$BR_BINARY" '.artifacts[$name] | select(test("^[a-f0-9]{64}$"))' \
        "$release/opt/op-build/execution-receipt.json") || return 1
    [[ $pid =~ ^[1-9][0-9]*$ && $pid == "$(act_pid "$BR_SERVICE")" &&
        /proc/$pid/exe -ef $binary && $(act_sha "$binary") == "$expected" ]]
}

# A receipt can outlive a just-stopped guest until the next projector pass.
# Match a currently running guest to its actual FUSE generation, not to the
# native instance UUID (a different identifier).
br_projected_guest() {
    local receipt=/run/opdbus/runit-ready/op-perspective-tls-projector view name
    name=$(timeout 30 incus --force-local --project default list --format=json 2>/dev/null |
        jq -er --slurpfile ready "$receipt" --argjson pid "$1" '
            [ .[] | select(.type=="container" and .status=="Running") | .name ] as $running |
            $ready[0] | select(.pid==$pid) | .projected_identities | map(.name |
                select(test("\\A[A-Za-z0-9][A-Za-z0-9_-]{0,62}\\z") and IN($running[]))) | first
        ' 2>/dev/null) || return 1
    view=/run/mounts/by-container/$name/3tchedFS
    mountpoint -q "$view" && timeout 5 jq -e --slurpfile ready "$receipt" --arg name "$name" --argjson pid "$1" '
        .mount_identity.kind=="container_bound" and (.instance_uuid as $generation |
            ($generation|type=="string") and $ready[0].pid==$pid and
            any($ready[0].projected_identities[]; .name==$name and .instance_uuid==$generation))
    ' "$view/.3tchedfs.json" >/dev/null 2>&1
}

br_start_owner() {
    local enabled=$1 state=$2 release pid remaining=$ACT_RESTART_WAIT
    if [[ $BR_SERVICE != op-perspective-tls-projector ]] || ! br_offline_migration; then
        br_wait_ready "$enabled"
        return
    fi
    release=$(jq -er .live.path "$state") || return 1
    br_wait_supervisor_ready "$enabled" || return 1
    # Plain up requests supervision without waiting for the guest-only check.
    "$ACT_SV" up "$enabled" </dev/null || return 1
    until pid=$(act_pid "$BR_SERVICE") && [[ -n $pid && /proc/$pid/exe -ef $(br_binary_path) ]]; do
        ((remaining > 0)) || return 1
        sleep 1
        remaining=$((remaining - 1))
    done
    act_healthy "$BR_SERVICE" stable:5 && br_projector_pinned "$release" "$pid" || return 1
    TX_PROJECTION_PENDING=1
    warn "$BR_SERVICE supervised, awaiting first guest; TLS projection is NOT ready"
}

br_wait_supervisor_ready() {
    local enabled=$1 unit remaining=${ACT_RESTART_WAIT:-30}
    unit=$(br_host_unit)
    [[ $enabled == "$(br_enabled)" && $remaining =~ ^[1-9][0-9]*$ ]] || return 1
    while :; do
        [[ -L $enabled && $(readlink -- "$enabled") == "$unit" ]] || return 1
        # runsv leaves supervise/ok behind after detach.  `sv status` succeeds
        # only after runsvdir has attached a replacement supervisor to it.
        if [[ -d $unit/supervise && ! -L $unit/supervise && -p $unit/supervise/ok ]] &&
            "$ACT_SV" status "$enabled" >/dev/null 2>&1; then
            return 0
        fi
        [[ (! -e $unit/supervise && ! -L $unit/supervise) ||
            (-d $unit/supervise && ! -L $unit/supervise) ]] || return 1
        ((remaining > 0)) || return 1
        sleep 1
        remaining=$((remaining - 1))
    done
}

br_prepare_sv_root() {
    local root mode
    root=$(br_host_sv_root)
    [[ $root == /* && $(normalize_path "$root") == "$root" ]] || return 1
    if [[ -e $root || -L $root ]]; then
        [[ -d $root && ! -L $root ]] || return 1
    else
        install -d -m 0755 -- "$root" || return 1
    fi
    [[ -n ${ACT_PREFIX:-} || $(stat -c %u "$root") == 0 ]] || return 1
    mode=$(stat -c %a "$root")
    (( (8#$mode & 0022) == 0 ))
}

br_tx_quiesce() {
    local snapshot=${TXN:-}/$BR_SNAPSHOT unit enabled
    [[ -d $snapshot ]] || return 0
    [[ ! -L $snapshot/attempted ]] || return 1
    touch "$snapshot/attempted" || return 1
    sync -f "$snapshot" || return 1
    br_cleanup_unit_stage || return 1
    br_cleanup_enable_stage || return 1
    unit=$(cat "$snapshot/unit-path") || return 1
    enabled=$(cat "$snapshot/enabled-path") || return 1
    if [[ -L $enabled ]]; then
        [[ $(readlink -- "$enabled") == "$unit" ]] || return 1
        br_disable_live || return 1
        install -m 0644 /dev/null "$unit/down" || return 1
    elif [[ -e $enabled ]]; then
        return 1
    fi
}

browser_route_tx_quiesce() {
    local context failed=0
    while IFS= read -r context; do
        br_use_context "$context"
        br_tx_quiesce || failed=1
    done < <(br_contexts)
    br_use_context browser-route
    return "$failed"
}

br_install_live_unit() (
    local source=$1 unit relative
    unit=$(br_host_unit)
    br_validate_unit "$source" || return 1
    br_prepare_sv_root || return 1
    br_cleanup_unit_stage || return 1
    local stage
    stage=$(br_unit_stage)
    install -d -m 0700 -- "$stage" || return 1
    trap 'br_cleanup_unit_stage >/dev/null 2>&1 || :' EXIT
    install -d -m 0755 -- "$stage/log" || return 1
    for relative in run finish check log/run; do
        install -m 0755 -- "$source/$relative" "$stage/$relative" || return 1
    done
    chmod 0755 -- "$stage" || return 1
    br_validate_unit "$stage" || return 1
    if [[ -e $unit || -L $unit ]]; then
        [[ -d $unit && ! -L $unit ]] || return 1
        br_validate_live_unit_members "$unit" || return 1
    else
        install -m 0644 /dev/null "$stage/down" || return 1
        mv -T -- "$stage" "$unit" || return 1
        trap - EXIT
        br_validate_live_unit_shape "$unit"
        return
    fi
    install -d -m 0755 -- "$unit/log" || return 1
    br_log_dir_is_contained "$unit" || return 1
    # Keep runsv from observing an incomplete definition or an old binary.
    install -m 0644 /dev/null "$unit/down" || return 1
    for relative in run finish check log/run; do
        mv -T -- "$stage/$relative" "$unit/$relative" || return 1
    done
    br_cleanup_unit_stage || return 1
    trap - EXIT
    br_validate_live_unit_shape "$unit"
)

br_remove_live_unit() {
    local unit=$1
    [[ $unit == "$(br_host_unit)" && $unit == /* ]] || return 1
    [[ ! -L $unit ]] || return 1
    [[ ! -e $unit ]] || {
        br_wait_supervisor_detached "$unit" || return 1
        br_validate_live_unit_members "$unit" || return 1
        mountpoint -q -- "$unit" && return 1
        find -P "$unit" -xdev -depth -delete || return 1
    }
}

br_supervisor_attached() {
    local unit=$1 cwd target
    for cwd in /proc/[0-9]*/cwd; do
        target=$(readlink -- "$cwd" 2>/dev/null || true)
        [[ $target != "$unit" && $target != "$unit/log" ]] || return 0
    done
    return 1
}

br_wait_supervisor_detached() {
    local unit=$1 remaining=${ACT_RESTART_WAIT:-30}
    [[ $remaining =~ ^[1-9][0-9]*$ ]] || return 1
    while br_supervisor_attached "$unit"; do
        ((remaining > 0)) || return 1
        sleep 1
        remaining=$((remaining - 1))
    done
}

br_disable_live() {
    local unit enabled
    unit=$(br_host_unit); enabled=$(br_enabled)
    br_cleanup_enable_stage || return 1
    if [[ -L $enabled ]]; then
        [[ $(readlink -- "$enabled") == "$unit" ]] || return 1
        if "$ACT_SV" status "$enabled" >/dev/null 2>&1; then
            "$ACT_SV" -w "$ACT_RESTART_WAIT" down "$enabled" </dev/null || return 1
        else
            # A first installation can fail before runsvdir attaches. With no
            # supervisor holding this exact unit, removing the enable link is
            # the complete quiesce action and lets rollback remove the staged
            # definition and binary without pretending the service ran.
            br_supervisor_attached "$unit" && return 1
        fi
        rm -- "$enabled" || return 1
    elif [[ -e $enabled ]]; then
        return 1
    fi
    br_wait_supervisor_detached "$unit"
}

br_act_print_plan() {
    local mode
    mode=$(br_candidate_mode) || return 1
    printf '\n  service %s: %s\n' "$BR_SERVICE" "$mode"
    printf '    release unit: %s\n' "$(br_candidate_unit)"
    printf '    live unit:    %s (authoritative new-unit runit root)\n' "$(br_host_unit)"
    printf '    binary:       %s\n' "$(br_binary_path)"
}

browser_route_act_print_plan() {
    local context
    while IFS= read -r context; do
        br_use_context "$context"
        br_act_print_plan
    done < <(br_contexts)
    br_use_context browser-route
}

br_act_stage_candidate() {
    local mode rid source stage
    mode=$(br_candidate_mode) || return 1
    [[ $mode == present ]] || return 0
    rid=$(act_release_id) || return 1
    source=$(act_artifact_dir); stage=$ACT_RELEASES/$rid/bin
    act_stage_binary "$source" "$stage" "$BR_BINARY"
}

browser_route_act_stage_candidate() {
    local context
    while IFS= read -r context; do
        br_use_context "$context"
        br_act_stage_candidate
    done < <(br_contexts)
    br_use_context browser-route
}

br_act_apply() {
    local snapshot=$TXN/$BR_SNAPSHOT mode rid stage unit enabled binary previous sha
    BR_ACT_RECORD=
    [[ -d $snapshot ]] || return 1
    [[ -f $snapshot/attempted && ! -L $snapshot/attempted ]] || return 1
    mode=$(cat "$snapshot/candidate") || return 1
    [[ $mode == present || $mode == absent ]] || return 1
    unit=$(br_host_unit) || return 1
    enabled=$(br_enabled) || return 1
    binary=$(br_binary_path) || return 1
    if [[ -f $snapshot/binary-link ]]; then previous=$(cat "$snapshot/binary-link")
    elif [[ -f $snapshot/binary-file ]]; then previous=regular-file
    else previous=absent; fi

    if [[ $mode == present ]]; then
        rid=$(act_release_id) || return 1
        stage=$ACT_RELEASES/$rid/bin/$BR_BINARY
        [[ -x $stage && ! -L $stage ]] || return 1
        br_install_live_unit "$(br_candidate_unit)" || return 1
        act_flip "$binary" "$stage" || return 1
        br_enable_live || return 1
        rm -f -- "$unit/down" || return 1
        br_start_owner "$enabled" "$TXN/candidate.json" || return 1
        sha=$(act_sha "$stage")
        BR_ACT_RECORD=$(jq -nc --arg s "$BR_SERVICE" --arg p "$binary" \
            --arg t "$stage" --arg prev "$previous" --arg sha "$sha" \
            '{service:$s,path:$p,target:$t,previous:$prev,sha256:$sha,unit_state:"present"}') || return 1
        if [[ $BR_SERVICE == op-perspective-tls-projector && ${TX_PROJECTION_PENDING:-0} == 1 ]]; then
            BR_ACT_RECORD=$(jq -c '.readiness_at_activation="awaiting-first-guest"' <<<"$BR_ACT_RECORD") || return 1
        else
            log "healthy: $BR_SERVICE"
        fi
    elif [[ $mode == absent ]]; then
        br_disable_live || return 1
        br_cleanup_unit_stage || return 1
        br_remove_live_unit "$unit" || return 1
        [[ ! -d $binary ]] || return 1
        rm -f -- "$binary" || return 1
        BR_ACT_RECORD=$(jq -nc --arg s "$BR_SERVICE" --arg p "$binary" \
            --arg prev "$previous" \
            '{service:$s,path:$p,target:"absent",previous:$prev,sha256:"absent",unit_state:"absent"}') || return 1
        log "removed $BR_SERVICE for selected release"
    else
        return 1
    fi
}

browser_route_act_apply() {
    local context failed=0 records='[]'
    BROWSER_ROUTE_ACT_RECORDS='[]'
    BROWSER_ROUTE_ACT_FAILED_SERVICE=
    while IFS= read -r context; do
        br_use_context "$context"
        if br_act_apply; then
            if [[ -n $BR_ACT_RECORD ]]; then
                records=$(jq -c --argjson record "$BR_ACT_RECORD" '. + [$record]' <<<"$records") || {
                    failed=1
                    BROWSER_ROUTE_ACT_FAILED_SERVICE=$BR_SERVICE
                    break
                }
            fi
        else
            failed=1
            BROWSER_ROUTE_ACT_FAILED_SERVICE=$BR_SERVICE
            break
        fi
    done < <(br_contexts)
    BROWSER_ROUTE_ACT_RECORDS=$records
    br_use_context browser-route
    return "$failed"
}

br_restore_binary() {
    local snapshot=$1 binary target tmp
    binary=$(cat "$snapshot/binary-path")
    [[ $binary == "$(br_binary_path)" ]] || return 1
    if [[ -f $snapshot/binary-link ]]; then
        target=$(cat "$snapshot/binary-link")
        act_flip "$binary" "$target"
    elif [[ -f $snapshot/binary-file ]]; then
        install -d -m 0755 -- "${binary%/*}" || return 1
        tmp=$(mktemp "${binary%/*}/.$BR_BINARY.golden-restore.XXXXXX") || return 1
        cp -a -- "$snapshot/binary-file" "$tmp" || { rm -f -- "$tmp"; return 1; }
        mv -T -- "$tmp" "$binary"
    elif [[ -f $snapshot/binary-absent ]]; then
        [[ ! -d $binary ]] || return 1
        rm -f -- "$binary"
    else
        return 1
    fi
}

br_restore_unit() (
    local snapshot=$1 unit relative stage
    unit=$(cat "$snapshot/unit-path")
    br_cleanup_unit_stage || return 1
    br_remove_live_unit "$unit" || return 1
    [[ -f $snapshot/unit-present ]] || return 0
    [[ -d $snapshot/unit && ! -L $snapshot/unit &&
        -d $snapshot/unit/log && ! -L $snapshot/unit/log ]] || return 1
    br_prepare_sv_root || return 1
    stage=$(br_unit_stage)
    install -d -m 0700 -- "$stage/log" || return 1
    trap 'br_cleanup_unit_stage >/dev/null 2>&1 || :' EXIT
    install -m 0644 /dev/null "$stage/down" || return 1
    for relative in run finish check log/run; do
        [[ -f $snapshot/unit/$relative && ! -L $snapshot/unit/$relative ]] || return 1
        cp -a -- "$snapshot/unit/$relative" "$stage/$relative" || return 1
    done
    if [[ -f $snapshot/unit/down ]]; then
        [[ ! -L $snapshot/unit/down ]] || return 1
        cp -a -- "$snapshot/unit/down" "$stage/down" || return 1
    fi
    chown --reference="$snapshot/unit/log" "$stage/log" || return 1
    chmod --reference="$snapshot/unit/log" "$stage/log" || return 1
    touch -r "$snapshot/unit/log" "$stage/log" || return 1
    chown --reference="$snapshot/unit" "$stage" || return 1
    chmod --reference="$snapshot/unit" "$stage" || return 1
    touch -r "$snapshot/unit" "$stage" || return 1
    mv -T -- "$stage" "$unit" || return 1
    trap - EXIT
    br_validate_live_unit_shape "$unit"
)

br_tx_restore() {
    local snapshot=${TXN:-}/$BR_SNAPSHOT unit enabled target failed=0
    [[ -d $snapshot ]] || return 0
    [[ ! -e $snapshot/attempted && ! -L $snapshot/attempted ]] && return 0
    [[ -f $snapshot/attempted && ! -L $snapshot/attempted ]] || return 1
    unit=$(cat "$snapshot/unit-path") || return 1
    enabled=$(cat "$snapshot/enabled-path") || return 1
    [[ $unit == "$(br_host_unit)" && $enabled == "$(br_enabled)" &&
        $(cat "$snapshot/binary-path") == "$(br_binary_path)" ]] || return 1
    br_disable_live || return 1
    br_restore_unit "$snapshot" || failed=1
    br_restore_binary "$snapshot" || failed=1
    if [[ -f $snapshot/enabled-link ]]; then
        target=$(cat "$snapshot/enabled-link")
        [[ $target == "$unit" && ! -e $enabled && ! -L $enabled ]] || failed=1
        if ((failed == 0)); then
            br_enable_live "$snapshot/enabled-symlink" || failed=1
        fi
        if ((failed == 0)) && [[ -f $snapshot/was-running ]]; then
            [[ -f $snapshot/unit/down ]] || rm -f -- "$unit/down"
            br_start_owner "$enabled" "$TXN/state.before" || failed=1
        elif ((failed == 0)); then
            "$ACT_SV" -w "$ACT_RESTART_WAIT" down "$enabled" </dev/null || failed=1
            [[ -f $snapshot/unit/down ]] || rm -f -- "$unit/down"
        fi
    elif [[ ! -f $snapshot/enabled-absent ]]; then
        failed=1
    elif [[ -f $snapshot/unit-present && ! -f $snapshot/unit/down ]]; then
        rm -f -- "$unit/down" || failed=1
    fi
    return "$failed"
}


browser_route_tx_restore() {
    local context failed=0
    while IFS= read -r context; do
        br_use_context "$context"
        br_tx_restore || failed=1
    done < <(br_restore_contexts)
    br_use_context browser-route
    return "$failed"
}
