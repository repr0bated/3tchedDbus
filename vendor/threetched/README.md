# threetched source build

This package carries the complete pinned upstream source for the threetched
threetched backing binary. It targets `zeroclaw-labs/zeroclaw` release
`v0.8.4`, commit `a56c345d51dd8ab562e9351e0d4ab83f6a741db9`.
`source.tar.gz` is a reproducible `gzip -n` encoding of the exact deterministic
Git archive; both compressed and uncompressed digests are fixed in `source.pin`.

```sh
./build-threetched.sh \
  --cache-dir /var/cache/op-dbus-build/threetched \
  --output-dir ../../target/threetched-artifacts/threetched
```

By default the helper verifies and uses the checked-in source archive before
considering its cache or the network. It also accepts `--source-dir` for a clean
checkout at the exact commit or `--source-archive` for an uncompressed archive
matching `source.pin`; the maintained working checkout is never an implicit
input. If the vendored archive is unavailable, it accepts a verified cache and
finally fetches the exact tag. It builds directly from that verified upstream
tree, applies no patches, and emits the upstream `zeroclaw` executable under
the release compatibility name `threetched` plus `manifest.json`.
The manifest binds the upstream commit/source archive and resulting binary.
It never writes `/usr/bin`, starts a service or changes runtime configuration.

The build enables `plugins-wasm-cranelift` so the threetched plugin command
group and ordinary WebAssembly extension loading are present. The helper
requires `plugin --help` to succeed before emitting the candidate. Building
this support does not turn on plugins or alter configured signature policy.

The build also verifies `config schema` against an empty, disposable
configuration directory: it expects a valid JSON object with no side-effects
on disk.

The artifact manifest uses `opdbus.threetched.v2` with `artifact.name = "threetched"`
and `source.mode = "upstream"`. It records the pinned commit, source archive,
and binary digest, and it contains no `patches` field. Preparation accepts that
manifest and refuses one that still has `patches`. A legacy manifest without
provenance cannot establish the distribution.
Golden preparation stages provenance under `/usr/share/op-dbus/threetched-manifests`.

The emitted executable is unmodified upstream `zeroclaw`. The release installs
that binary under the name `threetched`. Its `--version` string stays
`zeroclaw <tag>`. Cargo package names, source paths, licenses, and upstream
URLs stay as they are in the pinned commit.
