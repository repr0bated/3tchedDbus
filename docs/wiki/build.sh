#!/bin/sh
# docs/wiki/build.sh — build or serve the 3tched book.
#
#   sh docs/wiki/build.sh                 # regenerate pages, build HTML into docs/wiki/build/
#   sh docs/wiki/build.sh --api           # also cargo doc --no-deps for every workspace member
#   sh docs/wiki/build.sh --api op-blob _3tched-fs   # rustdoc for the named packages only
#   sh docs/wiki/build.sh serve [PORT]    # regenerate, then mdbook serve on 127.0.0.1 (default 3000)
#
# Needs mdbook (tested with v0.5.4). --api needs the workspace to compile
# (vendored RocksDB wants CXXFLAGS="-include cstdint", set below if unset).
# Writes only docs/wiki/src (generated pages), docs/wiki/build and target/doc.
set -eu
WIKI=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO=$(CDPATH='' cd -- "$WIKI/../.." && pwd)
command -v mdbook >/dev/null 2>&1 || { echo "mdbook not found; install with: cargo install mdbook" >&2; exit 1; }

sh "$WIKI/gen.sh"

case "${1:-}" in
serve)
    exec mdbook serve "$WIKI" -n 127.0.0.1 -p "${2:-3000}"
    ;;
esac

mdbook build "$WIKI"

if [ "${1:-}" = "--api" ]; then
    shift
    : "${CXXFLAGS:=-include cstdint}"
    export CXXFLAGS
    cd "$REPO"
    if [ "$#" -gt 0 ]; then
        pkgs=""
        for p in "$@"; do pkgs="$pkgs -p $p"; done
        # shellcheck disable=SC2086
        cargo doc --locked --no-deps $pkgs
    else
        cargo doc --locked --no-deps --workspace
    fi
    rm -rf "$WIKI/build/api"
    cp -r "$REPO/target/doc" "$WIKI/build/api"
    echo "rustdoc copied to $WIKI/build/api"
fi
echo "book: $WIKI/build/index.html"
