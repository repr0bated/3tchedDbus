#!/bin/bash
# Build the opt-in op-desktop-agent Debian package (graphical agent, confined
# connector and identity mount) for the approved Gnoppix amd64 glibc baseline, check
# it, and, given a signing key, publish authenticated repository metadata.
#
#   package.sh --glibc-baseline X.Y --out DIR [--sign-key KEY --suite NAME]
#
# The baseline is the glibc of the approved installation; a binary needing
# anything newer is refused. Without a key only the package and its
# provenance are written; unsigned repository metadata is never produced.
# The site settings and the connector key under /etc/op-dbus are provisioned
# by the administrator and are never packaged.
set -euo pipefail
fail() { echo "package: $*" >&2; exit 1; }
usage() { echo "usage: $0 --glibc-baseline X.Y --out DIR [--sign-key KEY --suite NAME]" >&2; exit 2; }
baseline='' out='' key='' suite=''
while [ $# -gt 0 ]; do
    case $1 in
        --glibc-baseline) baseline=${2:-}; shift 2 ;;
        --out) out=${2:-}; shift 2 ;;
        --sign-key) key=${2:-}; shift 2 ;;
        --suite) suite=${2:-}; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$baseline" ] && [ -n "$out" ] || usage
[[ $baseline =~ ^[0-9]+\.[0-9]+$ ]] || fail "the glibc baseline is a version such as 2.41"
if [ -n "$key$suite" ]; then
    [ -n "$key" ] && [ -n "$suite" ] || usage
    [[ $suite =~ ^[a-z0-9][a-z0-9.-]*$ ]] || fail "the suite is a lowercase name"
fi

here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
cd "$root"
pkg=op-desktop-agent
target=x86_64-unknown-linux-gnu
sources=(Cargo.toml Cargo.lock crates/op-linux-desktop crates/_3tched-fs deploy/linux-desktop)

# The provenance names one commit, so what is packaged must be exactly it.
git diff --quiet HEAD -- "${sources[@]}" || fail "the packaged sources have uncommitted changes"
[ -z "$(git ls-files --others --exclude-standard -- "${sources[@]}")" ] || fail "the packaged sources have untracked files"
commit=$(git rev-parse HEAD)
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct "$commit")
export SOURCE_DATE_EPOCH
# Cargo reads configuration before it resolves the package, including for
# pkgid. Run every Cargo command in an export of the recorded commit.
out=$(realpath -m -- "$out")
work=$(mktemp -d -- "${HOME:?}/.op-desktop-package.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source"
git archive "$commit" | tar -xf - -C "$work/source"
cd "$work/source"
here=$work/source/deploy/linux-desktop
export CARGO_TARGET_DIR=$work/target
version=$(cargo pkgid -p op-linux-desktop | sed 's/.*[#@]//')
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "unexpected crate version $version"
maintainer=$(sed -n 's/^authors *= *\[ *"\([^"]*\)".*/\1/p' Cargo.toml | head -1)
[ -n "$maintainer" ] || fail "the workspace names no author to use as maintainer"
seal() {
    grep -m1 -o '"[0-9]\+\.[0-9]\+\.[0-9]\+"' "crates/op-plugins/src/state_plugins/$1.rs" | tr -d '"'
}
carrier=$(seal browser_carrier)
player=$(seal media_player)
[ -n "$carrier" ] && [ -n "$player" ] || fail "seal versions not found"

CXXFLAGS="-include cstdint" nice -n 15 cargo build --locked --release --target "$target" -p op-linux-desktop --bins -j 6
bindir=$CARGO_TARGET_DIR/$target/release

stage=$work/$pkg
needed_glibc=2.0
for bin in op-desktop-agent op-desktop-connector op-desktop-mount; do
    file=$bindir/$bin
    header=$(readelf -h "$file")
    grep -q 'Class:.*ELF64' <<<"$header" && grep -q 'Machine:.*X86-64' <<<"$header" \
        || fail "$bin is not an amd64 binary"
    readelf -l "$file" | grep -q 'interpreter: /lib64/ld-linux-x86-64.so.2' || fail "$bin is not linked for amd64 glibc"
    for lib in $(readelf -d "$file" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
        case $lib in
            libc.so.6|libm.so.6|libgcc_s.so.1|ld-linux-x86-64.so.2) ;;
            *) fail "$bin links $lib, which the baseline does not provide" ;;
        esac
    done
    uses=$(objdump -T "$file" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -1)
    [ "$(printf '%s\n%s\n' "$baseline" "$uses" | sort -V | tail -1)" = "$baseline" ] \
        || fail "$bin needs glibc $uses, newer than the $baseline baseline"
    needed_glibc=$(printf '%s\n%s\n' "$needed_glibc" "$uses" | sort -V | tail -1)
    install -D -m 0755 "$file" "$stage/usr/libexec/$pkg/$bin"
    strip --strip-unneeded "$stage/usr/libexec/$pkg/$bin"
done
install -D -m 0644 "$here/systemd/op-desktop-connector.service" "$stage/usr/lib/systemd/system/op-desktop-connector.service"
install -D -m 0644 "$here/systemd/op-desktop-mount.service" "$stage/usr/lib/systemd/system/op-desktop-mount.service"
install -D -m 0644 "$here/tmpfiles/op-desktop-mount.conf" "$stage/usr/lib/tmpfiles.d/op-desktop-mount.conf"
install -D -m 0644 "$here/sysusers/op-desktop-agent.conf" "$stage/usr/lib/sysusers.d/op-desktop-agent.conf"
install -D -m 0644 "$here/dbus/com.threetched.DesktopConnector.conf" "$stage/usr/share/dbus-1/system.d/com.threetched.DesktopConnector.conf"
install -D -m 0644 "$here/dbus/com.threetched.DesktopConnector.service" "$stage/usr/share/dbus-1/system-services/com.threetched.DesktopConnector.service"
install -D -m 0644 "$here/autostart/op-desktop-agent.desktop" "$stage/etc/xdg/autostart/op-desktop-agent.desktop"

digest() { sha256sum "$1" | cut -d' ' -f1; }
provenance() {
    printf '{\n  "package": "%s",\n  "version": "%s",\n  "architecture": "amd64",\n  "target": "%s",\n' "$pkg" "$version" "$target"
    printf '  "source_commit": "%s",\n  "source_date_epoch": %s,\n  "rustc": "%s",\n' "$commit" "$SOURCE_DATE_EPOCH" "$(rustc --version)"
    printf '  "glibc_baseline": "%s",\n  "glibc_required": "%s",\n' "$baseline" "$needed_glibc"
    printf '  "seal_versions": {"browser_carrier": "%s", "media_player": "%s"},\n' "$carrier" "$player"
    printf '  "binaries": {"op-desktop-agent": "%s", "op-desktop-connector": "%s", "op-desktop-mount": "%s"}' \
        "$(digest "$stage/usr/libexec/$pkg/op-desktop-agent")" "$(digest "$stage/usr/libexec/$pkg/op-desktop-connector")" \
        "$(digest "$stage/usr/libexec/$pkg/op-desktop-mount")"
}
install -d -m 0755 "$stage/usr/share/doc/$pkg"
{ provenance; printf '\n}\n'; } > "$stage/usr/share/doc/$pkg/provenance.json"
chmod 0644 "$stage/usr/share/doc/$pkg/provenance.json"

install -d -m 0755 "$stage/DEBIAN"
for script in postinst prerm postrm; do
    install -m 0755 "$here/debian/$script" "$stage/DEBIAN/$script"
done
install -m 0644 "$here/debian/conffiles" "$stage/DEBIAN/conffiles"
{
    printf 'Package: %s\nVersion: %s\nArchitecture: amd64\nMaintainer: %s\n' "$pkg" "$version" "$maintainer"
    printf 'Installed-Size: %s\nSection: admin\nPriority: optional\n' "$(du -sk --exclude=DEBIAN "$stage" | cut -f1)"
    printf 'Depends: libc6 (>= %s), libgcc-s1, dbus, systemd, zenity, ca-certificates, fuse3\n' "$needed_glibc"
    printf 'Description: %s\n' "$(cat "$here/debian/description")"
} > "$stage/DEBIAN/control"

# Nothing privileged or secret goes in: no setuid, setgid or writable files
# (the agent's group is applied by postinst), no keys and no site settings.
[ -z "$(find "$stage" -path "$stage/DEBIAN" -prune -o -perm /7022 -print)" ] || fail "a file has special or writable modes"
[ ! -e "$stage/etc/op-dbus" ] || fail "site settings must not be packaged"
[ -z "$(grep -rIl -e '-----BEGIN' -e 'PRIVATE KEY' "$stage" || true)" ] || fail "key material found"

mkdir -p "$out"
deb=$out/${pkg}_${version}_amd64.deb
dpkg-deb --root-owner-group -Zxz --build "$stage" "$deb" >/dev/null
[ "$(dpkg-deb -f "$deb" Architecture)" = amd64 ] || fail "wrong package architecture"
expected="-rw-r--r-- root/root ./etc/xdg/autostart/op-desktop-agent.desktop
-rw-r--r-- root/root ./usr/lib/systemd/system/op-desktop-connector.service
-rw-r--r-- root/root ./usr/lib/systemd/system/op-desktop-mount.service
-rw-r--r-- root/root ./usr/lib/sysusers.d/op-desktop-agent.conf
-rw-r--r-- root/root ./usr/lib/tmpfiles.d/op-desktop-mount.conf
-rwxr-xr-x root/root ./usr/libexec/op-desktop-agent/op-desktop-agent
-rwxr-xr-x root/root ./usr/libexec/op-desktop-agent/op-desktop-connector
-rwxr-xr-x root/root ./usr/libexec/op-desktop-agent/op-desktop-mount
-rw-r--r-- root/root ./usr/share/dbus-1/system-services/com.threetched.DesktopConnector.service
-rw-r--r-- root/root ./usr/share/dbus-1/system.d/com.threetched.DesktopConnector.conf
-rw-r--r-- root/root ./usr/share/doc/op-desktop-agent/provenance.json"
expected=$(LC_ALL=C sort <<<"$expected")
actual=$(dpkg-deb -c "$deb" | awk '$1 !~ /^d/ {print $1, $2, $6}' | LC_ALL=C sort)
[ "$actual" = "$expected" ] || fail "unexpected package contents:
$actual"
[ -z "$(dpkg-deb -c "$deb" | awk '$2 != "root/root"')" ] || fail "an entry is not owned by root"

{ provenance; printf ',\n  "deb": {"file": "%s", "sha256": "%s"}\n}\n' "$(basename "$deb")" "$(digest "$deb")"; } \
    > "$out/${pkg}_${version}_amd64.provenance.json"

if [ -n "$key" ]; then
    repo=$out/repo
    pool=pool/main/o/$pkg
    list=dists/$suite/main/binary-amd64
    rm -rf "$repo"
    mkdir -p "$repo/$pool" "$repo/$list"
    cp "$deb" "$repo/$pool/"
    cp "$out/${pkg}_${version}_amd64.provenance.json" "$repo/$pool/"
    {
        dpkg-deb -f "$deb"
        printf 'Filename: %s/%s\nSize: %s\nSHA256: %s\n' "$pool" "$(basename "$deb")" "$(stat -c %s "$deb")" "$(digest "$deb")"
    } > "$repo/$list/Packages"
    gzip -9nk "$repo/$list/Packages"
    release=$repo/dists/$suite/Release
    {
        printf 'Origin: 3tched\nLabel: %s\nSuite: %s\nCodename: %s\n' "$pkg" "$suite" "$suite"
        printf 'Date: %s\nArchitectures: amd64\nComponents: main\nSHA256:\n' "$(date -u -R -d "@$SOURCE_DATE_EPOCH")"
        for index in Packages Packages.gz; do
            printf ' %s %s main/binary-amd64/%s\n' "$(digest "$repo/$list/$index")" "$(stat -c %s "$repo/$list/$index")" "$index"
        done
    } > "$release"
    gpg --batch --yes --local-user "$key" --digest-algo SHA512 --clearsign -o "$repo/dists/$suite/InRelease" "$release"
    gpg --batch --yes --local-user "$key" --digest-algo SHA512 --armor --detach-sign -o "$release.gpg" "$release"
    gpg --batch --verify "$repo/dists/$suite/InRelease" 2>/dev/null || fail "the signed metadata does not verify"
    gpg --batch --verify "$release.gpg" "$release" 2>/dev/null || fail "the detached signature does not verify"
fi
echo "$deb"
