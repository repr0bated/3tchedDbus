# Golden releases

Sources: `activate-golden.sh` (header, rewritten 2026-11-18),
`deploy/lib/golden/golden.sh`, `AGENTS.md` (deployment decisions of
2026-09-13, 2026-09-22 and 2026-10-14), `deploy/lib/golden/PRODUCTION-UI.md`.

## The one command

`./activate-golden.sh` at the repository root is the one command for deploying
a new version (owner, 2026-10-14). It hands every argument to
`deploy/lib/golden/golden.sh`.

```sh
./activate-golden.sh                       # plan (dry run, the default)
./activate-golden.sh status
./activate-golden.sh cut                   # print the cut plan
sudo ./activate-golden.sh cut --apply      # rotate slots (needs a work OS)
sudo ./activate-golden.sh activate --apply
```

Nothing changes without a verb and `--apply`.

## The design (2026-11-18)

From the script header:

- A btrfs subvolume holds the OS.
- Cargo builds in a chroot of that OS.
- A read-only snapshot of it becomes the live overlay.
- There are exactly two slots: live and one rollback.
- `activate` stages binaries, then runs the live slot's
  `op-grants-materializer generate --apply-to-live` (backup, validate, wait for
  `opdbus-grants` to be fresh, no restart) before service health checks.

The previous flow (staging into `/opt/op-dbus/golden` and rotating
`@opdbus-system-a/b` with `op-release-launch`) is no longer called from here.
Its kit remains in `deploy/release/`.

## Transport

Deployment is btrfs send/receive of the prepared snapshot. Releases are
received under `/opt/op-dbus/releases/<release-id>` and selected by the
`/opt/op-dbus/current` symlink. Writable supervision, credentials and runtime
data stay outside the read-only tree.

## Tags

The tag `golden-459` stays pinned on `main` to the original release.

## Before a release

1. Build and seal (see [Building](../guide/building.md)):
   `opblob seal-shm` and `opblob persist`, or an isolated catalog via
   `OP_PERSISTED_CATALOG_SOURCE`.
2. Check that the live and persisted catalogs match after activation.
3. The UI source is chosen with `GOLDEN_UI_SOURCE` (the vendored pop-art canvas by default,
   `3tched.com` as fallback). See [Chat and UI](../architecture/chat-and-ui.md).
