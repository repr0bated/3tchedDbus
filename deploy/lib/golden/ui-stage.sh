# Build only the pinned 3tched.com container app. Inspect retained releases by
# their own receipt, without consulting the build selector or current pin.

UI_HOST_STAGE=/usr/local/share/op-dbus/dashboard
UI_GUEST_STAGE=/usr/local/share/op-browser-ui
ACT_UI_LIVE=${GOLDEN_UI_LIVE:-/usr/local/share/op-dbus/dashboard-release}
UI_PIN_REL=vendor/3tched-ui/source.pin.json
UI_MANIFEST_PATH=/usr/share/op-dbus/ui-manifests/3tched-ui.json
UI_MANIFEST_FORMAT=opdbus.3tched-ui-repo.v2

ui_require_canonical_source() {
    local configured
    configured=$(setting GOLDEN_UI_SOURCE 3tched.com)
    [[ $configured == 3tched.com ]] ||
        die 'new releases require 3tched.com; remove the obsolete GOLDEN_UI_SOURCE override or set it to 3tched.com'
}

ui_pin_path() { printf '%s/%s' "$SOURCE_REPO" "$UI_PIN_REL"; }

ui_validate_pin() {
    local pin=$1
    [[ -f $pin && ! -L $pin ]] || die "UI pin absent: $pin"
    jq -e --arg manifest "$UI_MANIFEST_PATH" '
      .format == "opdbus.3tched-ui-source.v1"
      and .source.repo_url == "https://github.com/repr0bated/3tched.com"
      and .source.branch == "dev"
      and (.source.commit == null or (.source.commit | test("^[0-9a-f]{40}$")))
      and .build.command == "npm run build:container"
      and (.build.node_max_old_space_mb | type == "number" and . == floor and . >= 512 and . <= 4096)
      and (.build.default_jobs | type == "number" and . == floor and . >= 1 and . <= 2)
      and .artifacts.host_dashboard == "/usr/local/share/op-dbus/dashboard"
      and .artifacts.guest_browser_ui == "/usr/local/share/op-browser-ui"
      and .artifacts.manifest == $manifest
    ' "$pin" >/dev/null || die "UI pin failed 3tched.com source contract: $pin"
}

ui_release_manifest() {
    local base=$1 receipt=$1/opt/op-build/execution-receipt.json format
    [[ -f $receipt && ! -L $receipt ]] || die 'execution receipt required for staged UI'
    format=$(jq -er '.ui.format' "$receipt") || die 'execution receipt has no UI format'
    case $format in
        opdbus.kiroween-ui-repo.v1) printf '%s/usr/share/op-dbus/ui-manifests/kiroween-ui.json\n' "$base" ;;
        opdbus.3tched-ui-repo.v1|"$UI_MANIFEST_FORMAT") printf '%s%s\n' "$base" "$UI_MANIFEST_PATH" ;;
        *) die "unknown recorded UI format: $format" ;;
    esac
}

ui_validate_manifest() {
    local manifest=$1
    [[ -f $manifest && ! -L $manifest ]] || die "UI manifest absent: $manifest"
    jq -e --arg current "$UI_MANIFEST_FORMAT" '
      def hash: type == "string" and test("^[0-9a-f]{64}$");
      def commit: type == "string" and test("^[0-9a-f]{40}$");
      def text: type == "string" and length > 0;
      (.artifact.tree_sha256 | hash)
      and .artifact.host_base == "/usr/local/share/op-dbus/dashboard"
      and .artifact.guest_base == "/usr/local/share/op-browser-ui"
      and (.source.repo_url | text)
      and (if .format == "opdbus.kiroween-ui-repo.v1" then
          .source.provider == "vendored" and (.source.path | text)
          and (.source.lockfile_sha256 | hash) and .source.worktree == "vendored"
        elif .format == "opdbus.3tched-ui-repo.v1" or .format == $current then
          (.source.branch | text) and (.source.commit | commit)
          and .source.worktree == "pinned-commit"
          and (if .format == $current then
              .source.repo_url == "https://github.com/repr0bated/3tched.com"
              and .source.branch == "dev" and (.source.lockfile_sha256 | hash)
              and .artifact.application == "container-chat"
            else true end)
        else false end)
    ' "$manifest" >/dev/null || die "UI manifest failed its release contract: $manifest"
}

ui_receipt_fields() {
    jq -ce --arg current "$UI_MANIFEST_FORMAT" '
      {format, repo_url:.source.repo_url, tree_sha256:.artifact.tree_sha256}
      + (if .format == "opdbus.kiroween-ui-repo.v1" then
          (.source | {provider,path,lockfile_sha256,palette:(.palette // "wave")})
        else
          (.source | {branch,commit})
          + (if .format == $current then
              {lockfile_sha256:.source.lockfile_sha256, application:.artifact.application}
            else {} end)
        end)
    ' "$1"
}

ui_require_container_ui() {
    jq -e --arg format "$UI_MANIFEST_FORMAT" '
      .exit == 0 and .ui.format == $format and .ui.application == "container-chat"
    ' "$1/opt/op-build/execution-receipt.json" >/dev/null ||
        die 'new staging requires a successful 3tched.com container UI receipt; historical UIs are restore-only'
}

# The receipt excludes the host-only compliance subtree and hashes only
# regular files. Neither links nor an unhashed sibling belong in a guest SPA.
ui_validate_guest_tree() {
    local tree=$1
    [[ -d $tree && ! -L $tree && -f $tree/index.html && -d $tree/assets && ! -e $tree/compliance ]] ||
        die 'incomplete or non-guest SPA'
    find "$tree" -xdev -name $'*\n*' -printf 'invalid\n' -quit -o -printf '%D %y %s\n' |
        awk -v dev="$(stat -c %d -- "$tree")" '
          NF != 3 || $1 != dev || ($2 != "d" && $2 != "f") || NR > 16384 {exit 1}
          $2 == "f" {bytes += $3; if (bytes > 536870912) exit 1}
        ' || die 'invalid or oversized guest UI tree'
}

ui_tree_sha256() {
    # Hash the SPA payload only. Exclude host-only siblings such as compliance/
    # (door serves /compliance from dashboard/compliance; Golden must not fold
    # that tree into the UI digest or require it on the guest).
    local root=$1 rel
    [[ -d $root && ! -L $root ]] || die "UI tree absent: $root"
    (
        CDPATH='' cd -- "$root" || exit 1
        find . -type f ! -path './compliance' ! -path './compliance/*' -print | LC_ALL=C sort |
            while IFS= read -r rel; do
                sha256sum -- "$rel"
            done
    ) | sha256sum | cut -d' ' -f1
}

ui_repo_path() { normalize_path "$(setting GOLDEN_UI_REPO /srv/git/3tched.com)"; }

ui_git() {
    local repo=$1
    shift
    GIT_NO_REPLACE_OBJECTS=1 git --literal-pathspecs -c safe.directory="$repo" -C "$repo" "$@"
}

# Read only the pinned Git object and its declared build inputs. A dirty
# canonical checkout (including node_modules) is never part of a build.
ui_preflight_build() {
    local pin package mode path
    ui_require_canonical_source
    pin=$(ui_pin_path)
    ui_validate_pin "$pin"
    UI_COMMIT=$(jq -er '.source.commit // empty' "$pin") ||
        die "3tched.com container UI pin is pending: commit the complete app to canonical dev and set source.commit in $UI_PIN_REL"
    UI_REPO=$(ui_repo_path)
    [[ -d $UI_REPO ]] || die "canonical UI checkout absent: $UI_REPO"
    case $(ui_git "$UI_REPO" config --get remote.origin.url) in
        https://github.com/repr0bated/3tched.com|https://github.com/repr0bated/3tched.com.git|\
        git@github.com:repr0bated/3tched.com|git@github.com:repr0bated/3tched.com.git|\
        ssh://git@github.com/repr0bated/3tched.com|ssh://git@github.com/repr0bated/3tched.com.git) ;;
        *) die 'canonical UI checkout must have repr0bated/3tched.com as origin' ;;
    esac
    ui_git "$UI_REPO" merge-base --is-ancestor "$UI_COMMIT" refs/remotes/origin/dev ||
        die "UI pin $UI_COMMIT must be available on canonical origin/dev"
    for path in package.json package-lock.json src/container-chat/ContainerChat.svelte \
        src/container-chat/app/ChatPanel.svelte src/container-chat/catalog/sealed-catalog.ts \
        'src/container-chat/routes/[...path]/+page.svelte'; do
        mode=$(ui_git "$UI_REPO" ls-tree --format='%(objectmode)' "$UI_COMMIT" -- "$path")
        [[ $mode == 100644 || $mode == 100755 ]] ||
            die "UI pin $UI_COMMIT lacks tracked container build input $path; do not pin a dashboard-only commit"
    done
    package=$(ui_git "$UI_REPO" show "$UI_COMMIT:package.json")
    jq -e '(.scripts["build:container"] | type == "string" and length > 0)
        and (.dependencies["@json-render/svelte"] // .devDependencies["@json-render/svelte"])
        and (.dependencies.svelte // .devDependencies.svelte)' <<<"$package" >/dev/null ||
        die "UI pin $UI_COMMIT does not declare the Svelte build:container package; do not pin a dashboard-only commit"
    UI_LOCK_SHA=$(ui_git "$UI_REPO" show "$UI_COMMIT:package-lock.json" | sha256sum | cut -d' ' -f1)
    UI_MEM=$(jq -er '.build.node_max_old_space_mb' "$pin")
    UI_JOBS=$(jq -er '.build.default_jobs' "$pin")
    if (( JOBS < UI_JOBS )); then UI_JOBS=$JOBS; fi
}

ui_require_current_ui() {
    local base=$1
    ui_preflight_build
    ui_require_container_ui "$base"
    jq -e --arg commit "$UI_COMMIT" --arg lock "$UI_LOCK_SHA" '
      .ui.commit == $commit and .ui.lockfile_sha256 == $lock
    ' "$base/opt/op-build/execution-receipt.json" >/dev/null ||
        die 'staged container UI does not match the current 3tched.com commit and lockfile pin'
}

plan_ui_build() {
    local pin commit
    ui_require_canonical_source
    pin=$(ui_pin_path)
    ui_validate_pin "$pin"
    if commit=$(jq -er '.source.commit // empty' "$pin"); then
        would "export canonical 3tched.com origin/dev@$commit from $(ui_repo_path); npm ci from its lockfile; VITE_CONTAINER_CHAT=1 npm run build:container"
    else
        would "block new builds: $UI_PIN_REL has no immutable 3tched.com container app commit"
    fi
    would "stage host assets at $WORK$UI_HOST_STAGE and guest assets at $WORK$UI_GUEST_STAGE (preserve dashboard/compliance)"
    would "write $WORK$UI_MANIFEST_PATH (format $UI_MANIFEST_FORMAT) and record the UI on execution-receipt.json"
}

# Sync a built SPA into a destination directory (replace SPA payload only).
# Explicitly preserves sibling trees such as compliance/ under the host dashboard.
ui_sync_tree() {
    local src=$1 dest=$2
    [[ -f $src/index.html && -d $src/assets ]] || die "UI dist incomplete: $src"
    install -d -m 0755 -- "$dest"
    if [[ -d $dest/assets ]]; then rm -rf -- "$dest/assets"; fi
    find "$dest" -mindepth 1 -maxdepth 1 ! -name assets -print0 2>/dev/null |
        while IFS= read -r -d '' entry; do
            case ${entry##*/} in
                compliance)
                    # Door serves /compliance from dashboard/compliance; never wipe it.
                    continue ;;
                *.html|*.js|*.css|*.svg|*.png|*.ico|*.woff*|*.map|robots.txt|favicon.*)
                    rm -rf -- "$entry" ;;
            esac
        done
    cp -a -- "$src/." "$dest/"
    [[ -f $dest/index.html && -d $dest/assets ]] || die "UI sync incomplete: $dest"
}

do_ui_build() (
    if [[ $APPLY != 1 ]]; then plan_ui_build; return; fi
    local tmp dist tree manifest_tmp host_dest guest_dest man_dest owner home
    local -a npm_cmd
    tmp=$(mktemp -d /tmp/golden-ui.XXXXXX)
    trap 'rm -rf -- "$tmp"' EXIT
    ui_git "$UI_REPO" archive --format=tar "$UI_COMMIT" | tar -x -C "$tmp" ||
        die "cannot export pinned UI commit $UI_COMMIT"
    [[ -f $tmp/package-lock.json && ! -L $tmp/package-lock.json &&
        $(sha256sum -- "$tmp/package-lock.json" | cut -d' ' -f1) == "$UI_LOCK_SHA" ]] ||
        die 'pinned UI lockfile missing or different after export'
    npm_cmd=(env "PATH=/usr/local/bin:$PATH" "NODE_OPTIONS=--max-old-space-size=$UI_MEM"
        "UV_THREADPOOL_SIZE=$UI_JOBS" SVELTEKIT_BASE_PATH= VITE_CONTAINER_CHAT=1 "BACKEND_REPO=$SOURCE_REPO"
        npm --prefix "$tmp")
    owner=$(stat -c %U "$UI_REPO")
    if [[ $(id -u) == 0 && $owner != root ]]; then
        home=$(getent passwd "$owner" | cut -d: -f6)
        chown -R -- "$owner" "$tmp"
        npm_cmd=(runuser -u "$owner" -- env "HOME=$home" "${npm_cmd[@]:1}")
    fi
    log "building 3tched.com container app at $UI_COMMIT (locked dependencies; jobs=$UI_JOBS, heap=${UI_MEM}m)"
    if ! "${npm_cmd[@]}" ci --offline --engine-strict --include=dev --no-audit --no-fund; then
        "${npm_cmd[@]}" ci --prefer-offline --engine-strict --include=dev --no-audit --no-fund ||
            die "locked npm ci failed for pinned UI $UI_COMMIT"
    fi
    "${npm_cmd[@]}" run build:container || die "container UI build failed for pinned commit $UI_COMMIT"
    dist=$tmp/dist
    [[ -f $dist/index.html && -d $dist/assets ]] || die 'container UI build produced no dist/index.html or dist/assets'
    [[ ! -e $dist/compliance && ! -L $dist/compliance ]] || die 'container UI may not replace host dashboard/compliance'
    tree=$(ui_tree_sha256 "$dist")
    host_dest=$WORK$UI_HOST_STAGE
    guest_dest=$WORK$UI_GUEST_STAGE
    man_dest=$WORK$UI_MANIFEST_PATH
    install -d -m 0755 -- "$host_dest/compliance"
    ui_sync_tree "$dist" "$host_dest"
    ui_sync_tree "$dist" "$guest_dest"
    [[ $(ui_tree_sha256 "$host_dest") == "$tree" && $(ui_tree_sha256 "$guest_dest") == "$tree" ]] ||
        die 'staged host or guest SPA differs from the 3tched.com build'
    install -d -m 0755 -- "$(dirname -- "$man_dest")"
    manifest_tmp=$(mktemp "$WORK/usr/share/op-dbus/ui-manifests/.3tched-ui.XXXXXX")
    jq -n --arg format "$UI_MANIFEST_FORMAT" --arg commit "$UI_COMMIT" --arg lock "$UI_LOCK_SHA" \
        --arg tree "$tree" --arg host "$UI_HOST_STAGE" --arg guest "$UI_GUEST_STAGE" '
        {format:$format,
         source:{repo_url:"https://github.com/repr0bated/3tched.com",branch:"dev",commit:$commit,
                 worktree:"pinned-commit",lockfile_sha256:$lock},
         artifact:{application:"container-chat",tree_sha256:$tree,host_base:$host,guest_base:$guest}}
        ' >"$manifest_tmp"
    ui_validate_manifest "$manifest_tmp"
    chmod 0644 "$manifest_tmp"
    sync -f "$manifest_tmp"
    mv -T -- "$manifest_tmp" "$man_dest"
    sync -f "$(dirname -- "$man_dest")"
    log "staged 3tched.com container UI tree_sha256=$tree into host+guest paths"
)

verify_ui_stage() {
    local base=$1 manifest host guest tree receipt_ui
    manifest=$(ui_release_manifest "$base") || return 1
    ui_validate_manifest "$manifest"
    receipt_ui=$(ui_receipt_fields "$manifest") || return 1
    jq -e --argjson staged "$receipt_ui" '
      .ui as $ui | $staged | to_entries | all(.[]; $ui[.key] == .value)
    ' "$base/opt/op-build/execution-receipt.json" >/dev/null ||
        die 'recorded UI source and artifact pins differ from the staged manifest'
    host=$base$UI_HOST_STAGE
    guest=$base$UI_GUEST_STAGE
    [[ -f $host/index.html && -d $host/assets ]] || die "release missing host UI: $host"
    [[ -f $guest/index.html && -d $guest/assets ]] || die "release missing guest UI: $guest"
    tree=$(jq -er .artifact.tree_sha256 "$manifest")
    [[ $(ui_tree_sha256 "$host") == "$tree" ]] || die 'host UI tree differs from manifest'
    [[ $(ui_tree_sha256 "$guest") == "$tree" ]] || die 'guest UI SPA tree differs from host'
}

ui_record_on_receipt() {
    local receipt=$WORK/opt/op-build/execution-receipt.json manifest=$WORK$UI_MANIFEST_PATH tmp
    ui_validate_manifest "$manifest"
    tmp=$(mktemp "$WORK/opt/op-build/.execution-receipt.XXXXXX")
    jq --argjson ui "$(ui_receipt_fields "$manifest")" '.ui=$ui' "$receipt" >"$tmp"
    chmod 0644 "$tmp"; sync -f "$tmp"
    mv -T -- "$tmp" "$receipt"; sync -f "$WORK/opt/op-build"
}

act_ui_release_dir() {
    local rid=$1
    printf '%s/%s/ui' "$ACT_RELEASES" "$rid"
}

act_print_ui_plan() {
    local rid src man cur resolved cursha new
    rid=$(act_release_id || true)
    src=$(act_live_os)
    printf '\n  UI: swap the release-pinned SPA with the backend under the same rollback\n'
    if [[ -f $src/opt/op-build/execution-receipt.json ]] &&
        man=$(ui_release_manifest "$src") && [[ -f $man ]]; then
        jq -r '"    format:        \(.format)",
               "    commit:        \(.source.commit // "not recorded")",
               "    lockfile_sha:  \(.source.lockfile_sha256 // "not recorded")",
               "    tree_sha256:   \(.artifact.tree_sha256)"' "$man"
        printf '    host stage:    %s%s (compliance/ preserved)\n' "$src" "$UI_HOST_STAGE"
        printf '    guest stage:   %s%s (seed/import path)\n' "$src" "$UI_GUEST_STAGE"
    else
        printf '    staged:        ABSENT (no recorded UI for this slot)\n'
    fi
    cur=$ACT_PREFIX$ACT_UI_LIVE
    resolved=$(readlink -f -- "$cur" 2>/dev/null || printf '%s' "$cur")
    cursha=absent
    if [[ -d $resolved ]]; then cursha=$(ui_tree_sha256 "$resolved" 2>/dev/null || printf 'unreadable'); fi
    new=$(act_ui_release_dir "${rid:-?}")
    printf '    live path:     %s -> %s  tree=%s\n' "$cur" "$resolved" "$cursha"
    printf '    new:           %s/  (copied from live slot host dashboard)\n' "$new"
    printf '    rollback:      prior symlink/target restored with service owners\n'
}

act_stage_ui() {
    local rid=$1 src=$2 stage tree man
    man=$(ui_release_manifest "$src") || return 1
    ui_validate_manifest "$man"
    [[ -f $src$UI_HOST_STAGE/index.html ]] || die "live slot missing host UI"
    stage=$(act_ui_release_dir "$rid")
    install -d -m 0755 -- "$stage"
    ui_sync_tree "$src$UI_HOST_STAGE" "$stage"
    tree=$(ui_tree_sha256 "$stage")
    [[ $tree == "$(jq -er .artifact.tree_sha256 "$man")" ]] || die 'staged release UI tree mismatches manifest'
    install -d -m 0755 -- "$(dirname -- "$stage")"
    install -m 0644 -- "$man" "$(dirname -- "$stage")/ui-manifest.json"
    log "staged UI release tree $stage sha256=$tree"
}

act_flip_ui() {
    # Flip only; ledger projection is recorded after act_write_ledger (same as opblob).
    # First conversion: live hosts often have a real directory at dashboard-release.
    # ln -sfn + mv -T cannot replace a directory (EISDIR), so move it aside (or
    # renameat2-exchange when available) before placing the golden symlink.
    local rid=$1 path=$ACT_PREFIX$ACT_UI_LIVE new prev exchanged=0
    new=$(act_ui_release_dir "$rid")
    [[ -f $new/index.html ]] || die "staged UI missing index.html: $new"
    install -d -m 0755 -- "$(dirname -- "$path")"
    if [[ -L $path ]]; then
        prev=$(readlink -- "$path")
        act_flip "$path" "$new"
    elif [[ -d $path ]]; then
        prev=$ACT_RELEASES/pre-golden-ui-$(date +%Y%m%d-%H%M%S)
        install -d -m 0755 -- "$(dirname -- "$prev")"
        ln -sfn -- "$new" "$path.golden-new"
        if command -v python3 >/dev/null 2>&1 &&
            python3 - "$path.golden-new" "$path" <<'PY'
import os, sys
AT_FDCWD = -100
RENAME_EXCHANGE = 1 << 1
try:
    os.renameat2(AT_FDCWD, sys.argv[1], AT_FDCWD, sys.argv[2], flags=RENAME_EXCHANGE)
except (AttributeError, OSError, NotImplementedError):
    sys.exit(1)
PY
        then
            mv -T -- "$path.golden-new" "$prev" || die "cannot relocate exchanged prior UI directory to $prev"
            exchanged=1
        else
            rm -f -- "$path.golden-new"
            mv -T -- "$path" "$prev" || die "cannot move aside prior UI directory: $path"
            act_flip "$path" "$new"
        fi
        log "first UI conversion: prior directory at $prev (exchange=$exchanged)"
    else
        prev=
        act_flip "$path" "$new"
    fi
    ACT_UI_PREV=${prev:-}
    [[ $(readlink -f -- "$path") == "$(readlink -f -- "$new")" ]] || die "UI live path does not resolve to $new"
    log "flipped UI: $path -> $new (previous ${prev:-absent})"
}

act_project_ui() {
    local rid=$1 path=$ACT_PREFIX$ACT_UI_LIVE new sha prev=${ACT_UI_PREV:-} manifest
    new=$(act_ui_release_dir "$rid")
    manifest=$(ui_release_manifest "$(act_live_os)") || return 1
    [[ -L $path ]] || die "UI live path is not a golden symlink: $path"
    [[ $(readlink -f -- "$path") == "$(readlink -f -- "$new")" ]] || die "UI live path does not resolve to $new"
    sha=$(ui_tree_sha256 "$new")
    act_ledger_put .projections.ui "$(jq -nc --arg p "$path" --arg t "$new" --arg prev "$prev" --arg sha "$sha" \
        --slurpfile ui "$manifest" '
        $ui[0] as $m | {path:$p,target:$t,previous:$prev,tree_sha256:$sha,
          source:(if $m.format == "opdbus.kiroween-ui-repo.v1" then "kiroween" else "3tched.com" end)}
        + ($m.source | {commit,lockfile_sha256} | with_entries(select(.value != null)))
    ')"
    log "projected UI: $path -> $new (previous ${prev:-absent}) tree_sha256=$sha"
}
