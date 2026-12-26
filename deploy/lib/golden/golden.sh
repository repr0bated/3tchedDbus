#!/usr/bin/env bash
# One permanent writable build OS; immutable release paths beneath @upper.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
# Digests (UI tree, catalog, preflight) hash `sort` output; pin the collation so
# a release hashed from one shell verifies from another (release 384 was hashed
# under C, then recover ran under en_US.UTF-8 and refused it).
LC_ALL=C
export LC_ALL
umask 022
SCRIPT_DIR=$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)
APPLY=0 WITH_BUILD=0 VERB=plan MOUNT_POINT= STAGE=
# dev-release: only these workspace packages are compiled (cargo -p each).
DEV_PACKAGES=()
REVIEWED_REMOVALS=
STAGE_FILE=${GOLDEN_STAGE_FILE:-/etc/op-dbus/env/OP_RELEASE_STAGE}
JOBS=${GOLDEN_CARGO_JOBS:-}
die() { printf 'golden: %s\n' "$*" >&2; exit 1; }
log() { printf 'golden: %s\n' "$*"; }
warn() { printf 'golden: warning: %s\n' "$*" >&2; }
would() { printf '  would: %s\n' "$*"; }
normalize_path() { realpath -s -m -- "$1"; }
os_dir_of() { printf '%s' "$1"; }
subvol_id() { btrfs inspect-internal rootid "$1"; }
subvol_uuid() { btrfs subvolume show "$1" | awk '$1=="UUID:" {print $2}'; }
is_subvolume() { [[ -d $1 && ! -L $1 ]] && btrfs subvolume show "$1" >/dev/null 2>&1; }
subvol_readonly() { [[ $(btrfs property get -ts "$1" ro) == ro=true ]]; }
setting() {
    local name=$1 fallback=${2:-} file=/etc/op-dbus/env/$1
    if [[ -n ${!name:-} ]]; then printf '%s' "${!name}"; return; fi
    if [[ -e $file || -L $file ]]; then
        [[ -f $file && ! -L $file && $(stat -c %u:%g:%a "$file") == 0:0:600 ]] ||
            die "unsafe setting: $file"
        tr -d '\n' <"$file"
    else printf '%s' "$fallback"; fi
}
release_path() {
    local relative=${1#"$ROOT/"}
    [[ $1 == "$(normalize_path "$1")" && $1 == "$ROOT/"*/os &&
        $relative != */*/* ]] || die "release outside @upper: $1"
}
resolve_layout() {
    HOST_MOUNT=$(normalize_path "$(setting GOLDEN_HOST_MOUNT /mnt)")
    WORK=$(normalize_path "$(setting GOLDEN_WORK "$HOST_MOUNT/@opdbus-system-a")")
    ROOT=$(normalize_path "$(setting GOLDEN_ROOT "$HOST_MOUNT/@upper")")
    # A recovery plan describes saved evidence, not the current boot state.
    if [[ $VERB == recover && $APPLY != 1 ]]; then return; fi
    FSID=$(setting GOLDEN_FSID)
    WORK_UUID=$(setting GOLDEN_WORK_UUID)
    UPPER_UUID=$(setting GOLDEN_UPPER_UUID)
    STATE=$ROOT/golden-state.json
    CANDIDATE_STATE=$ROOT/golden-candidate.json
    SOURCE_REPO=$(setting GOLDEN_SOURCE_REPO /srv/git/3tchedDbus)
    LIVE= ROLLBACK=
    if [[ -f $STATE ]]; then
        LIVE=$(jq -er '.live.path // empty' "$STATE")
        ROLLBACK=$(jq -r '.rollback.path // empty' "$STATE")
        release_path "$LIVE"
        [[ -z $ROLLBACK ]] || release_path "$ROLLBACK"
    fi
}
require_layout() {
    [[ $(id -u) == 0 ]] || die 'apply must run as root'
    [[ -n $FSID && -n $WORK_UUID && -n $UPPER_UUID ]] || die 'filesystem and subvolume UUID settings are required'
    [[ $WORK == "$HOST_MOUNT/@opdbus-system-a" && $ROOT == "$HOST_MOUNT/@upper" ]] || die 'unsupported permanent layout'
    [[ $(findmnt -rn -M "$HOST_MOUNT" -o FSTYPE,FSROOT) == 'btrfs /' &&
        $(findmnt -rn -M "$HOST_MOUNT" -o UUID) == "$FSID" ]] || die 'top-level FSID differs'
    [[ $(realpath -e "$WORK") == "$WORK" && $(realpath -e "$ROOT") == "$ROOT" ]] || die 'layout contains symlinks'
    [[ $(subvol_uuid "$WORK") == "$WORK_UUID" && $(subvol_uuid "$ROOT") == "$UPPER_UUID" ]] || die 'subvolume UUID differs'
    subvol_readonly "$WORK" && die 'build OS must remain writable'
    [[ -f $WORK/etc/os-release ]] || die 'full OS absent'
    [[ $SOURCE_REPO == /* && $(realpath -e -- "$SOURCE_REPO") == "$SOURCE_REPO" ]] ||
        die "source repository must be an absolute path without symlinks: $SOURCE_REPO"
    [[ -f $SOURCE_REPO/Cargo.toml && ! -L $SOURCE_REPO/Cargo.toml ]] || die "source repository has no Cargo.toml: $SOURCE_REPO"
}
require_readonly_release() {
    release_path "$1"
    is_subvolume "$1" && subvol_readonly "$1" || die "not a readonly release: $1"
    [[ $(findmnt -rn -T "$1" -o UUID) == "$FSID" ]] || die 'release FSID differs'
    local record
    record=$(jq -ec --arg path "$1" '.live,.rollback | select(.path==$path)' "${ACT_STATE:-$STATE}")
    [[ $(subvol_id "$1") == "$(jq -r .id <<<"$record")" &&
        $(subvol_uuid "$1") == "$(jq -r .uuid <<<"$record")" ]] || die 'release identity differs'
}
atomic_state() {
    local tmp
    tmp=$(mktemp "$ROOT/.golden-state.XXXXXX")
    cat >"$tmp"
    chmod 0644 "$tmp"; sync -f "$tmp"
    mv -T -- "$tmp" "$STATE"; sync -f "$ROOT"
}
usage() {
    cat <<'EOF'
Usage: golden.sh [--apply|--dry-run] [--with-build] [--jobs N] [--mount PATH] [--force] [--allow-catalog-change] [--reviewed-removals ID[,ID...]] [--stage development|production] [-p PACKAGE ...] VERB
Verbs: status plan init build seal cut release rotate rollback catalog-prepare mount-overlay activate activate-fuse deploy project recover prune
(dev-release is reached only through ./dev-release.sh at the repo root; it is not a golden verb.)
./dev-release.sh runs dev-release -p PACKAGE [-p PACKAGE ...], everyday development on this host:
build compiles only the named packages (cargo -p) in the warm build-OS target, so
every other binary stays from the last build, then seal, cut (readonly snapshot,
no send/receive) and the usual overlay swap with live/rollback. Its receipt
records partial_packages. deploy --with-build (whole workspace) is for delivery.
init verifies the existing writable @opdbus-system-a; it never creates an OS.
build bind-mounts GOLDEN_SOURCE_REPO (default /srv/git/3tchedDbus) at
/opt/op-build.src, compiles the workspace, then builds the pinned 3tched.com
container app into host+guest asset paths and records both on
execution-receipt.json. Unknown or legacy UI sources are rejected. A retained source copy at
/opt/op-build.src is kept.
build preflight (preflight.sh) refuses a non-default source, a source/sealed-catalog
plugin version mismatch (--allow-catalog-change) and an already-built commit (--force).
seal separately reviews plugin removals and seals/stages inside the build OS. It stops on
any removal unless --reviewed-removals names exactly the removed plugin IDs (staged and
host persisted, combined); the reviewed set is recorded on catalog-seal-receipt.json.
cut refuses unless the source digest and current 3tched.com container UI pin
match the execution receipt, then stages a unique readonly @upper/<release>/os.
--stage (activate/deploy) records the release stage the bridge reads from
/etc/op-dbus/env/OP_RELEASE_STAGE. Human approval of chat mutations is on only
in production; without the flag the recorded stage is kept (none recorded = development).
rollback transacts the complete prior owner selection (binaries + UI).
Every committed deploy/rollback then keeps only the live and rollback releases
(plus ids in GOLDEN_PINNED_RELEASES) and the selected catalog-before plus one
other; prune shows (default) or applies (--apply) the same retention.
recover (default or --dry-run) reports the journal phase, saved prior selection and candidate.
Only recover --apply retries the guarded restore; the plan does not verify a release or its UI.
project journals the binary projections (opblob, op-chat-shell) and admin-down FUSE pins onto the current live release.
Settings: /etc/op-dbus/env/GOLDEN_{HOST_MOUNT,WORK,ROOT,FSID,WORK_UUID,UPPER_UUID,SOURCE_REPO,UI_REPO,UI_SOURCE,PINNED_RELEASES}.
No Incus/ublk build-root fallback. Cut/activation never seal.
Build never seals; seal never publishes the host's live or persisted catalog.
EOF
}
# Cargo workers when neither --jobs nor GOLDEN_CARGO_JOBS is given: every core,
# but no more than one per 2 GiB of available memory, so parallel rustc and
# link steps stay clear of the OOM killer. The old fixed default of 2 left 14 of
# 16 cores idle and turned any cold workspace build into hours.
default_cargo_jobs() {
    local cores mem_kib by_mem
    cores=$(nproc)
    mem_kib=$(awk '$1=="MemAvailable:" {print $2; exit}' /proc/meminfo)
    by_mem=$(( ${mem_kib:-0} / 2097152 ))
    (( by_mem >= 1 )) || by_mem=1
    (( cores < by_mem )) && by_mem=$cores
    printf '%s' "$by_mem"
}
parse_args() {
    local selected=0
    while (($#)); do
        case $1 in
            --apply) APPLY=1 ;;
            --dry-run) APPLY=0 ;;
            --with-build) WITH_BUILD=1 ;;
            --force) FORCE=1 ;;
            --allow-catalog-change) ALLOW_CATALOG_CHANGE=1 ;;
            --jobs) [[ $# -ge 2 ]] || die 'missing jobs'; JOBS=$2; shift ;;
            -p|--package)
                [[ $# -ge 2 && $2 =~ ^[A-Za-z0-9_-]+$ ]] || die 'package needs a workspace package name'
                DEV_PACKAGES+=("$2"); shift ;;
            --mount) [[ $# -ge 2 ]] || die 'missing mount'; MOUNT_POINT=$2; shift ;;
            --stage) [[ $# -ge 2 ]] || die 'missing stage'; STAGE=$2; shift ;;
            --reviewed-removals) [[ $# -ge 2 ]] || die 'missing reviewed removals'; REVIEWED_REMOVALS=$2; shift ;;
            -h|--help) usage; exit 0 ;;
            --*) die "unsupported flag: $1" ;;
            *) [[ $selected == 0 ]] || die 'only one verb accepted'; VERB=$1; selected=1 ;;
        esac
        shift
    done
    [[ -n $JOBS ]] || JOBS=$(setting GOLDEN_CARGO_JOBS "$(default_cargo_jobs)")
    [[ $JOBS =~ ^[1-9][0-9]*$ ]] || die 'jobs must be positive'
    case $STAGE in ''|development|production) ;; *) die 'stage must be development or production';; esac
    case $VERB in status|plan|init|build|seal|cut|release|rotate|rollback|catalog-prepare|mount-overlay|activate|activate-fuse|deploy|dev-release|project|recover|prune) ;; *) die "unknown verb: $VERB";; esac
    if [[ $VERB == dev-release ]]; then
        [[ ${OP_DEV_RELEASE_ENTRY:-} == dev-release.sh ]] ||
            die 'dev-release is not a golden verb; run ./dev-release.sh (golden/activate-golden.sh is client delivery only)'
        ((${#DEV_PACKAGES[@]})) || die 'dev-release needs at least one -p PACKAGE; a full workspace build is the delivery path (deploy --with-build)'
    else
        ((${#DEV_PACKAGES[@]} == 0)) || die '-p/--package is only for dev-release'
    fi
}
print_status() {
    printf 'work=%s\nrelease_root=%s\nstate=%s\nlive=%s\nrollback=%s\n' "$WORK" "$ROOT" "$STATE" "$LIVE" "$ROLLBACK"
    [[ ! -f $STATE ]] || cat "$STATE"
}
# Build caches live in a nested subvolume of the build OS. A btrfs snapshot does
# not descend into nested subvolumes, so `cut` releases get an empty directory
# here, never the cache contents.
BUILD_CACHE=/var/cache/op-build
BUILD_CXXFLAGS='-include cstdint'
build_cache_prepare() {
    local host=$WORK$BUILD_CACHE
    if ! is_subvolume "$host"; then
        [[ ! -e $host && ! -L $host ]] || die "build cache exists but is not a subvolume: $host"
        install -d -m 0755 "${host%/*}"
        btrfs subvolume create "$host" >/dev/null
    fi
    install -d -m 0700 "$host/ccache" "$host/rocksdb"
}
# Keyed by the locked cozorocks source checksum, target and C++ flags, so a
# cozorocks bump or flag change compiles RocksDB again instead of reusing a stale archive.
cozorocks_locked() {
    awk -v field="$1" '/^\[\[package\]\]/{f=0} /^name = "cozorocks"$/{f=1} f && $1==field {gsub(/"/,"",$3); print $3; exit}' "$SOURCE_REPO/Cargo.lock"
}
rocksdb_cache_dir() {
    local sum
    sum=$(cozorocks_locked checksum)
    [[ $sum =~ ^[0-9a-f]{64}$ ]] || die 'cozorocks checksum absent from Cargo.lock'
    printf '%s/rocksdb/%s' "$BUILD_CACHE" \
        "$(printf '%s|x86_64-unknown-linux-gnu|%s' "$sum" "$BUILD_CXXFLAGS" | sha256sum | cut -c1-16)"
}
# Keep a RocksDB archive already compiled in the build target. Only an out dir
# whose build-script output names the locked cozorocks version is accepted.
rocksdb_cache_harvest() {
    local dir=$WORK$1 version pattern newest='' stamp path unit
    [[ ! -f $dir/librocksdb.a ]] || return 0
    version=$(cozorocks_locked version)
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || die 'cozorocks version absent from Cargo.lock'
    pattern="/cozorocks-${version//./\\.}([^0-9A-Za-z.+-]|$)"
    while read -r stamp path; do
        unit=${path%/out/librocksdb.a}
        if grep -Eqs -- "$pattern" "$unit/run/stdout" "$unit/output"; then newest=$path; break; fi
    done < <(find "$WORK/opt/op-build/target/x86_64-unknown-linux-gnu/release/build" \
        -path '*cozorocks*/out/librocksdb.a' -type f -printf '%T@ %p\n' 2>/dev/null | sort -rn)
    [[ -n $newest ]] || { warn "no built librocksdb.a for cozorocks $version to cache"; return 0; }
    install -d -m 0700 "$dir"
    install -m 0600 "$newest" "$dir/.librocksdb.a.tmp"
    mv -T "$dir/.librocksdb.a.tmp" "$dir/librocksdb.a"
    log "cached RocksDB archive for cozorocks $version at $1/librocksdb.a (from ${newest#"$WORK"})"
}
# The browser streams through chat_sdk.Turn. Neither the old guest runner
# nor the host relay that launches it belongs in the release.
GOLDEN_EXCLUDES=(--exclude op-chat-interface --exclude op-chat-responder)
plan_build() {
    plan_preflight
    would "bind $SOURCE_REPO at $WORK/opt/op-build.src (retained copy renamed once, kept); chroot $WORK; cd /opt/op-build.src"
    would "build caches in nested subvolume $WORK$BUILD_CACHE: ccache gcc/g++ and sccache rustc (installed into the build OS if absent); target librocksdb.a harvested first, then linked via ROCKSDB_LIB_DIR"
    local scope="--workspace ${GOLDEN_EXCLUDES[*]}" package
    if ((${#DEV_PACKAGES[@]})); then
        scope=; for package in "${DEV_PACKAGES[@]}"; do scope+="-p $package "; done
        scope+="(plus packages required by the retained build receipt)"
    fi
    would "paired retained schema capture; native --target x86_64-unknown-linux-gnu; CXXFLAGS='$BUILD_CXXFLAGS'; cargo build $scope --release -j$JOBS"
    plan_ui_build
}
do_build() {
    if [[ $APPLY != 1 ]]; then plan_build; return; fi
    require_lifecycle_lock
    assert_no_cargo
    ui_preflight_build
    [[ -x $WORK/root/.cargo/bin/cargo ]] || die 'retained toolchain absent'
    local commit dirty digest
    commit=$(source_commit) && [[ $commit =~ ^[0-9a-f]{40}$ ]] || die "source repository HEAD unreadable: $SOURCE_REPO"
    dirty=$(source_dirty)
    digest=$(source_digest "$SOURCE_REPO")
    preflight_source
    preflight_catalog
    preflight_receipt "$commit" "$digest"
    if ((${#DEV_PACKAGES[@]})); then complete_dev_package_selection; fi
    capture_pair
    install -d -m 0700 "$WORK$CAPTURE_CONFIG"
    build_cache_prepare
    local rocks_dir cache_env=()
    rocks_dir=$(rocksdb_cache_dir)
    rocksdb_cache_harvest "$rocks_dir"
    preflight_caches "$rocks_dir"
    if [[ -f $WORK$rocks_dir/librocksdb.a ]]; then
        cache_env+=(ROCKSDB_LIB_DIR="$rocks_dir" ROCKSDB_STATIC=1)
        log "linking cached RocksDB from $rocks_dir"
    fi
    if [[ ! -x $WORK/usr/bin/ccache ]]; then
        log 'installing ccache into the build OS only'
        ( build_mounts_enter
          chroot "$WORK" env DEBIAN_FRONTEND=noninteractive PATH=/usr/sbin:/usr/bin:/sbin:/bin \
              apt-get install -y --no-install-recommends ccache )
        [[ -x $WORK/usr/bin/ccache ]] || die 'ccache install into the build OS failed'
    fi
    # Owner (2026-12-14): sccache must be on. It caches rustc for dependency crates;
    # workspace crates build incrementally (profile.release incremental = true), which
    # sccache does not cache, so the two together cover the whole tree.
    if [[ ! -x $WORK/usr/bin/sccache && ! -x $WORK/root/.cargo/bin/sccache ]]; then
        log 'installing sccache into the build OS only'
        ( build_mounts_enter
          chroot "$WORK" env DEBIAN_FRONTEND=noninteractive PATH=/usr/sbin:/usr/bin:/sbin:/bin \
              apt-get install -y --no-install-recommends sccache )
        [[ -x $WORK/usr/bin/sccache ]] || die 'sccache install into the build OS failed'
    fi
    cache_env+=(CC='ccache gcc' CXX='ccache g++' CCACHE_DIR="$BUILD_CACHE/ccache"
        CCACHE_MAXSIZE=20G CCACHE_COMPILERCHECK=content)
    local sccache_line
    while IFS= read -r sccache_line; do [[ -z $sccache_line ]] || cache_env+=("$sccache_line"); done < <(sccache_env)
    # Delivery builds the whole workspace; dev-release builds only its packages
    # in the same warm target, so every other artifact stays from the last build.
    local cargo_scope=(--workspace "${GOLDEN_EXCLUDES[@]}") package
    if ((${#DEV_PACKAGES[@]})); then
        cargo_scope=()
        for package in "${DEV_PACKAGES[@]}"; do cargo_scope+=(-p "$package"); done
        log "dev-release: compiling only ${DEV_PACKAGES[*]}"
    fi
    jq -n --arg commit "$commit" --argjson dirty "$dirty" --arg repo "$SOURCE_REPO" --arg digest "$digest" \
        '{exit:null,phase:"building",source_commit:$commit,source_dirty:$dirty,source_repo:$repo,source_digest:$digest}' \
        >"$WORK/opt/op-build/execution-receipt.json"
    sync -f "$WORK/opt/op-build/execution-receipt.json"
    # The sccache server daemonizes from the first rustc. It must not inherit
    # the lifecycle lock (fd 9) or outlive the build: a surviving server held
    # the lock and the build OS /dev, so seal/cut refused the next step.
    (
        build_mounts_enter
        chroot "$WORK" env CXXFLAGS="$BUILD_CXXFLAGS" CARGO_TARGET_DIR=/opt/op-build/target \
            THREETCHED_CAPTURE_BIN="$CAPTURE_BIN" THREETCHED_CAPTURE_MANIFEST="$CAPTURE_MANIFEST" \
            THREETCHED_CONFIG_DIR="$CAPTURE_CONFIG" "${cache_env[@]}" \
            HOME=/root PATH=/root/.cargo/bin:/usr/local/bin:/usr/bin:/bin \
            sh -c 'cd /opt/op-build.src && /root/.cargo/bin/cargo build "$@"; rc=$?
                [ -z "${RUSTC_WRAPPER:-}" ] || "$RUSTC_WRAPPER" --stop-server >/dev/null 2>&1 || true
                exit "$rc"' sh \
                "${cargo_scope[@]}" --release --target x86_64-unknown-linux-gnu -j"$JOBS" 9>&-
    )
    rocksdb_cache_harvest "$rocks_dir"
    stage_audience_policy
    record_build_receipt "$digest" "$commit" "$dirty"
    # Build and record the canonical container app from the preflighted commit.
    do_ui_build
    ui_record_on_receipt
    # Plain-HTTP browser entry (op-web-entry) ships in the same OS snapshot.
    do_web_entry_build
    # The browser route adapter's immutable runit definition ships in the
    # release-owned service inventory; live first-install is transactional.
    do_browser_route_build
    plugin_bus_build
    # NotebookLM local capture helpers and unit ride in the same OS snapshot.
    notebook_sync_build
}
do_cut() {
    if [[ $APPLY != 1 ]]; then
        [[ $WITH_BUILD != 1 ]] || plan_build
        would "if $WORK/opt/op-build/target is a mount, copy receipt executables onto the underlying directory"
        would "readonly snapshot $WORK into new $ROOT/golden-release-<stamp>.XXXXXX/os (includes staged GUI)"
        would "stage $CANDIDATE_STATE only; boot selection stays unchanged until complete deployment"
        return
    fi
    require_lifecycle_lock
    tx_no_pending
    [[ $WITH_BUILD != 1 ]] || do_build
    assert_no_cargo
    ui_require_current_ui "$WORK"
    verify_release_inputs "$WORK" "$SOURCE_REPO"
    stage_mounted_target_artifacts
    local directory commit digest record previous=null
    commit=$(jq -er .source_commit "$WORK/opt/op-build/execution-receipt.json")
    digest=$(jq -er .source_digest "$WORK/opt/op-build/execution-receipt.json")
    directory=$(mktemp -d "$ROOT/golden-release-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
    btrfs subvolume snapshot -r "$WORK" "$directory/os"
    subvol_readonly "$directory/os" || die 'snapshot is not readonly'
    verify_release_inputs "$directory/os"
    [[ ! -f $STATE ]] || previous=$(jq -c .live "$STATE")
    record=$(jq -nc --arg path "$directory/os" --arg id "$(subvol_id "$directory/os")" \
        --arg uuid "$(subvol_uuid "$directory/os")" --arg commit "$commit" --arg digest "$digest" \
        '{path:$path,id:$id,uuid:$uuid,commit:$commit,source_digest:$digest,readonly:true}')
    ( STATE=$CANDIDATE_STATE
      jq -n --arg fsid "$FSID" --arg work "$WORK" --arg uuid "$WORK_UUID" \
        --argjson live "$record" --argjson rollback "$previous" \
        '{version:2,fsid:$fsid,work:{path:$work,uuid:$uuid},live:$live,rollback:$rollback}' | atomic_state
    )
}
do_rollback() {
    [[ -n $LIVE && -n $ROLLBACK ]] || die 'no live/rollback pair'
    if [[ $APPLY != 1 ]]; then would 'stage reverse selection and transact the complete owner transition'; return; fi
    require_lifecycle_lock
    tx_no_pending
    require_readonly_release "$LIVE"; require_readonly_release "$ROLLBACK"
    jq '.live as $live | .live=.rollback | .rollback=$live' "$STATE" >"$CANDIDATE_STATE.new"
    sync -f "$CANDIDATE_STATE.new"; mv -T "$CANDIDATE_STATE.new" "$CANDIDATE_STATE"
    do_catalog_prepare
    deploy_candidate rollback
}
# Two slots only: after a committed transition the live release and its
# rollback stay and every other @upper/golden-release-* goes, its readonly os
# subvolume first, then its retired overlay upper/work. A release the state
# names, one any mount still references, or one whose subvolume id is listed in
# GOLDEN_PINNED_RELEASES (comma-separated, e.g. the golden-459 pin) is kept.
prune_releases() {
    local keep_live keep_rollback dir id pinned kept=0 deleted=0
    [[ -f $STATE ]] || { warn 'release retention skipped: no boot selection'; return 0; }
    keep_live=$(jq -er '.live.path' "$STATE") || { warn 'release retention skipped: live unreadable'; return 0; }
    keep_rollback=$(jq -r '.rollback.path // empty' "$STATE")
    pinned=,$(setting GOLDEN_PINNED_RELEASES | tr -d ' '),
    for dir in "$ROOT"/golden-release-*; do
        [[ -d $dir && ! -L $dir && $dir == "$(normalize_path "$dir")" ]] || continue
        if [[ $dir/os == "$keep_live" || $dir/os == "$keep_rollback" ]]; then kept=$((kept + 1)); continue; fi
        if is_subvolume "$dir/os" && id=$(subvol_id "$dir/os") && [[ $pinned == *",$id,"* ]]; then
            log "kept pinned release $id: ${dir#"$ROOT/"}"; kept=$((kept + 1)); continue
        fi
        if findmnt -rn -o TARGET,SOURCE,OPTIONS | grep -qF -- "$dir/"; then
            warn "retained mounted release: ${dir#"$ROOT/"}"; kept=$((kept + 1)); continue
        fi
        if [[ $APPLY != 1 ]]; then would "delete retired release ${dir#"$ROOT/"}"; deleted=$((deleted + 1)); continue; fi
        if is_subvolume "$dir/os" && ! btrfs subvolume delete "$dir/os" >/dev/null; then
            warn "could not delete release subvolume: ${dir#"$ROOT/"}/os"; kept=$((kept + 1)); continue
        fi
        rm -rf --one-file-system -- "$dir" || { warn "could not remove release directory: ${dir#"$ROOT/"}"; kept=$((kept + 1)); continue; }
        log "deleted retired release ${dir#"$ROOT/"}"; deleted=$((deleted + 1))
    done
    log "release retention: kept=$kept deleted=$deleted (live + rollback only)"
}
mount_one() {
    local target=$1 lower=$2 upper=${2%/os}/upper work=${2%/os}/work options
    case $target in /run/opdbus-os-golden|/run/opdbus-os-live|/run/opdbus-os-stage.*) ;; *) die "unsupported target: $target";; esac
    options="lowerdir=$lower,upperdir=$upper,workdir=$work"
    if mountpoint -q "$target"; then
        [[ $(findmnt -rn -M "$target" -o FSTYPE) == overlay &&
            ,$(findmnt -rn -M "$target" -o OPTIONS), == *",$options,"* ]] || die "existing mount differs: $target"
        return
    fi
    install -d -m 0755 -- "$upper" "$work" "$target"
    [[ -z $(find "$target" -mindepth 1 -maxdepth 1 -print -quit) ]] || die 'nonempty mount target'
    mount -t overlay overlay -o "$options" "$target"
}
do_mount_overlay() {
    [[ -n $LIVE ]] || die 'no selected release'
    if [[ $APPLY != 1 ]]; then would "mount $LIVE at ${MOUNT_POINT:-/run/opdbus-os-golden}"; return; fi
    require_readonly_release "$LIVE"
    mount_one "${MOUNT_POINT:-/run/opdbus-os-golden}" "$LIVE"
}
do_deploy() {
    if [[ $APPLY != 1 ]]; then do_cut; would 'transact candidate overlay/services/FUSE, then publish boot selection last'; would 'after commit, delete releases other than live/rollback/pinned and catalog-befores other than selected + one'; return; fi
    do_cut
    do_catalog_prepare
    deploy_candidate
}
# Owner (2026-12-17): everyday development on antix1 releases with dev-release.
# It compiles only the named packages in the warm build-OS target (all other
# artifacts stay from the last build), restages the pinned UI and units, seals
# (an unchanged catalog verifies in place; removals still stop for review), then
# cuts a readonly CoW snapshot of the build OS and swaps the overlay with the
# usual live/rollback pair. No btrfs send/receive. The full workspace build plus
# send/receive (deploy --with-build) is the delivery path for clients.
do_dev_release() {
    if [[ $APPLY != 1 ]]; then
        plan_build
        would 'seal: verify the staged catalog, or seal a new one (stops on plugin removals unless --reviewed-removals)'
        do_deploy
        return
    fi
    # Admission can change during the build. Check again in the transaction
    # immediately before live publication and quiescence.
    plugin_bus_preflight
    do_build
    record_catalog_seal
    do_deploy
}
# The release stage is the operator's, given at deployment; the bridge reads it
# at start (activation restarts it). Root-owned 0600, written atomically.
print_stage() {
    local recorded=none
    [[ ! -f $STAGE_FILE ]] || recorded=$(cat "$STAGE_FILE")
    log "release stage: recorded=$recorded requested=${STAGE:-keep}"
}
record_stage() {
    [[ -n $STAGE ]] || { print_stage; return 0; }
    local tmp="$STAGE_FILE.tmp.$$"
    install -m 600 -o root -g root /dev/null "$tmp"
    printf '%s\n' "$STAGE" >"$tmp"
    mv -T -- "$tmp" "$STAGE_FILE"
    log "release stage recorded: $STAGE"
}
. "$SCRIPT_DIR/activate.sh"
. "$SCRIPT_DIR/build-receipt.sh"
. "$SCRIPT_DIR/ui-stage.sh"
. "$SCRIPT_DIR/web-entry-stage.sh"
. "$SCRIPT_DIR/browser-route-stage.sh"
. "$SCRIPT_DIR/plugin-bus-stage.sh"
. "$SCRIPT_DIR/notebook-sync-stage.sh"
. "$SCRIPT_DIR/preflight.sh"
. "$SCRIPT_DIR/catalog-transition.sh"
. "$SCRIPT_DIR/transaction.sh"
main() {
    parse_args "$@"; resolve_layout
    if [[ $APPLY == 1 ]]; then
        require_layout
        exec 9>"$ROOT/.golden.lock"
        flock -n 9 || die 'another golden operation owns this layout'
    fi
    case $VERB in
        status) print_status ;;
        plan) print_status; plan_build; do_cut ;;
        init) [[ $APPLY != 1 ]] || log "retained writable build OS verified: $WORK" ;;
        build) do_build ;;
        seal) record_catalog_seal ;;
        cut|release|rotate) do_cut ;;
        rollback) do_rollback ;;
        catalog-prepare) do_catalog_prepare ;;
        mount-overlay) do_mount_overlay ;;
        activate|activate-fuse)
            if [[ $APPLY == 1 ]]; then deploy_candidate; else print_stage; act_print_plan; fi
            ;;
        recover) do_recover ;;
        project) do_project ;;
        deploy) do_deploy ;;
        dev-release) do_dev_release ;;
        prune) [[ $APPLY != 1 ]] || { require_lifecycle_lock; tx_no_pending; }; prune_releases; prune_catalog_befores ;;
    esac
}
if [[ ${GOLDEN_LIB:-0} != 1 ]]; then main "$@"; fi
