#!/bin/sh
# activate-golden.sh — front door for the golden OS-slot release.
#
# Client delivery only: the full workspace build (deploy --with-build) and
# btrfs send/receive. It refuses dev-release; everyday development on antix1
# uses ./dev-release.sh at the repo root.
#
# Rewritten 2026-11-18 to match the approved design: a btrfs subvolume holds
# the OS, cargo builds in a chroot of that OS, a read-only snapshot of it
# becomes the live overlay, and there are exactly two slots (live and one
# rollback). Dry-run / plan is the default; pass a verb and --apply to mutate.
#
# The previous flow (payload staging into /opt/op-dbus/golden, then the
# native op-release-launch kit rotating @opdbus-system-a/b) is not invoked
# from here. That kit remains in deploy/release/ and is not deleted.
#
#   ./activate-golden.sh              # plan (dry-run)
#   ./activate-golden.sh status
#   ./activate-golden.sh cut          # print the cut plan
#   sudo ./activate-golden.sh cut --apply   # actually rotate slots (requires a work OS)
#   sudo ./activate-golden.sh activate --apply
#     After cut, activate stages binaries, then checks that the host's grants
#     are valid and live. It never adds a grant: `op-grants-materializer
#     generate` writes a script that its approvers must sign before root runs it.
set -eu
REPO=$(CDPATH='' cd -- "$(dirname -- "$(readlink -f -- "$0")")" && pwd)
# Default to plan when invoked with no arguments.
if [ "$#" -eq 0 ]; then
    set -- plan
fi
for arg do
    if [ "$arg" = dev-release ]; then
        echo 'golden: dev-release is not a golden verb; run ./dev-release.sh (golden/activate-golden.sh is client delivery only)' >&2
        exit 1
    fi
done
exec "$REPO/deploy/lib/golden/golden.sh" "$@"
