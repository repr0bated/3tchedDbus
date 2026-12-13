# Pinned 3tched.com container UI for Golden

This is the only source pin for new Golden UI releases, including Kiroween.
Golden archives the pinned commit from canonical `origin/dev`, installs its
locked dependencies with `npm ci`, and uses
`VITE_CONTAINER_CHAT=1 npm run build:container` to produce the root SPA.
The generic dashboard build and checkout-local modifications are not release
inputs.

`source.commit` stays `null` until an owner-reviewed immutable commit contains
the complete container app and its `build:container` command. Update the pin
only to that commit, then review the `./activate-golden.sh build` plan. A
successful private build is not permission to pin or deploy local edits.

Golden records the container target, source commit, lockfile and output
hashes in the v2 `3tched-ui.json` manifest and the execution receipt. Existing
immutable UI artifacts are verified against their own receipts. The old
vendored UI trees and the earlier dashboard pin are historical only.
