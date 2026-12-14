# Building

All cargo commands run from the repository root. Source: `AGENTS.md`,
"Workspace shape and build".

## Rules before you run cargo

- **One Cargo process at a time.** If cargo, rustc or Clippy is running, do
  not start another.
- **Workspace-wide builds, checks or tests need an explicit request.**
  Otherwise build one crate with `-p <crate>`.
- The native target is `x86_64-unknown-linux-gnu`.
- A cargo run never installs binaries or restarts services.
- JEV owns Cargo model selection and worker routing (owner, 2026-10-17).

## Commands

```sh
cargo check -p <crate>
cargo build -p <crate>
cargo build --workspace                      # only on explicit request
CXXFLAGS="-include cstdint" cargo build --workspace --release
```

Release builds need `CXXFLAGS="-include cstdint"`: the vendored RocksDB in
`cozorocks` fails on modern GCC without it.

## After a release build: seal the catalog

The bridge only consumes sealed blobs; it never reseals them. After a build,
run the freshly built `opblob` explicitly:

```sh
sudo target/release/opblob seal-shm   # reseal the live catalog in /dev/shm
sudo target/release/opblob persist    # keep the catalog across reboot
```

For isolated release preparation, `opblob seal-plugins <new-catalog-dir>` and
pass that directory as `OP_PERSISTED_CATALOG_SOURCE`. After an explicit GNU
target build, use `target/x86_64-unknown-linux-gnu/release/opblob`. A full
reseal sweeps plugin ids absent from the build, so keep a recoverable copy
first. See [Schema and sealed blobs](../architecture/schema-and-blobs.md).

Building and sealing prepare a release; they do not deploy it. Deployment is
[`./activate-golden.sh`](../operations/golden.md).

## Tests and checks

Tests, Clippy, formatting and `/verify` run **only when the owner asks**
(owner correction, 2026-10-18). CI does not gate `cargo test` or
`cargo clippy`; "CI green" does not mean tests pass. When requested:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
```

## Rust first

No new Python files in the repository. New automation goes in Rust or in shell
with POSIX tools (`jq`, `curl`, `busctl`, `sv`). Existing Python scripts under
`scripts/` are kept as they are.

## API documentation

`sh docs/wiki/build.sh --api [crates...]` runs `cargo doc --no-deps` (for the
named crates, or the whole workspace) and copies `target/doc` into the book at
`build/api/`. Each crate page links to its API docs there. This is optional and
is not run by a plain book build.
