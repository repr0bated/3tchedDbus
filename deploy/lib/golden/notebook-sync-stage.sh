# Sourced by golden.sh. NotebookLM local capture: the helper scripts and the
# notebook-sources-sync runit unit ship in the release OS and are installed
# from the live slot on activation, never from the mutable checkout.
# Remote upload stays gated by the unit's own consent marker and session.
NOTEBOOK_SYNC_STAGE=/opt/op-build/notebook-sync
NOTEBOOK_SYNC_SV=notebook-sources-sync
NOTEBOOK_SYNC_SCRIPTS=(notebook-sync notebook-sources-sync-up notebook-sources-upload
    export-llm-sessions-to-notebooklm-sources.py uv-tools/notebook_sync.py)
NOTEBOOK_SYNC_UNIT=(run check finish log/run)

notebook_sync_build() {
    local file src dst
    [[ $APPLY == 1 ]] || { would 'stage NotebookLM capture helpers and the notebook-sources-sync unit'; return; }
    for file in "${NOTEBOOK_SYNC_SCRIPTS[@]}"; do
        src=$SOURCE_REPO/scripts/$file
        dst=$WORK$NOTEBOOK_SYNC_STAGE/scripts/$file
        [[ -f $src && $(realpath -e -- "$src") == "$src" ]] || die "invalid release input: scripts/$file"
        br_prepare_contained_parent "$WORK" "$dst" || die "unsafe staging path: $dst"
        install -m 0755 -- "$src" "$dst"
    done
    for file in "${NOTEBOOK_SYNC_UNIT[@]}"; do
        src=$SOURCE_REPO/deploy/runit/$NOTEBOOK_SYNC_SV/$file
        dst=$WORK$NOTEBOOK_SYNC_STAGE/sv/$file
        [[ -f $src && -x $src && $(realpath -e -- "$src") == "$src" ]] || die "invalid release input: $NOTEBOOK_SYNC_SV/$file"
        br_prepare_contained_parent "$WORK" "$dst" || die "unsafe staging path: $dst"
        install -m 0755 -- "$src" "$dst"
    done
}

# Local capture is not a release-critical service: a failure here is reported
# and never rolls back the binaries and UI that already went live.
notebook_sync_act_apply() {
    local src scripts sv link file
    src=$(act_live_os)$NOTEBOOK_SYNC_STAGE
    scripts=$ACT_PREFIX/usr/share/op-dbus/notebook-sync/scripts
    sv=$ACT_PREFIX/etc/sv/$NOTEBOOK_SYNC_SV
    link=$ACT_ENABLED_DIR/$NOTEBOOK_SYNC_SV
    if [[ ! -d $src/scripts || ! -d $src/sv ]]; then
        warn "live slot carries no NotebookLM capture stage; $NOTEBOOK_SYNC_SV left as it is"
        return 0
    fi
    for file in "${NOTEBOOK_SYNC_SCRIPTS[@]}"; do
        install -D -m 0755 -o root -g root -- "$src/scripts/$file" "$scripts/$file" || return 1
    done
    for file in "${NOTEBOOK_SYNC_UNIT[@]}"; do
        install -D -m 0755 -o root -g root -- "$src/sv/$file" "$sv/$file" || return 1
    done
    if [[ -L $link ]]; then
        # The unit's check waits for a complete local capture, which can
        # take longer than sv's default seven seconds.
        "$ACT_SV" -w "${ACT_RESTART_WAIT:-90}" restart "$link" </dev/null || return 1
    elif [[ -e $link ]]; then
        warn "$link exists and is not a runsvdir link; $NOTEBOOK_SYNC_SV not enabled"
        return 1
    else
        ln -s -- "$sv" "$link" || return 1
    fi
    log "notebook-sources-sync installed from $src; local capture every cycle into /home/jeremy/.notebooklm-sources/.local-capture"
}

notebook_sync_act_print_plan() {
    printf '  NotebookLM capture: install release-staged helpers to %s/usr/share/op-dbus/notebook-sync/scripts and unit %s/etc/sv/%s, enable and restart (failure is a warning only)\n' \
        "$ACT_PREFIX" "$ACT_PREFIX" "$NOTEBOOK_SYNC_SV"
}
