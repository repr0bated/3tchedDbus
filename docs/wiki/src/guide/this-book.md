# About this book

The book lives in `docs/wiki/` and is built with
[mdBook](https://rust-lang.github.io/mdBook/) (0.5.4 was used). It sits beside
the existing documentation and does not replace or move any of it.

## Layout

| Path | Hand-written or generated |
| --- | --- |
| `docs/wiki/book.toml` | Hand-written book configuration. |
| `docs/wiki/SUMMARY.in.md` | Hand-written table of contents template. Edit this, not `src/SUMMARY.md`. |
| `docs/wiki/gen.sh` | Generates the reference pages and `src/SUMMARY.md`. |
| `docs/wiki/build.sh` | Runs `gen.sh`, then builds or serves the book. |
| `src/introduction.md`, `src/guide/`, `src/architecture/`, `src/operations/`, `src/glossary.md`, `src/unconfirmed.md` | Hand-written. |
| `src/crates/*.md` | Generated, one page per crate, from `Cargo.toml`, `//!` crate docs, `src/bin`, modules and README. |
| `src/specs/*.md` | Generated, one page per Kiro spec in `.kiro/specs/`. |
| `src/library/docs/` | Symlinks to existing files and folders in `docs/`. |
| `src/library/repo/` | Symlinks to root documents such as `AGENTS.md` and `HANDOFF.md`. |
| `build/` | Build output. Not committed. |

Because the Library and specs are symlinks, the original documents stay the
single source. Their own relative links keep working inside the book.

## Build, serve, and API docs

```sh
sh docs/wiki/build.sh                  # gen.sh + mdbook build -> docs/wiki/build/
sh docs/wiki/build.sh serve [PORT]     # gen.sh + mdbook serve on 127.0.0.1 (default 3000)
sh docs/wiki/build.sh --api [crate...] # cargo doc --no-deps, copied to build/api/
```

`serve` binds to `127.0.0.1` only. To read it from another machine, use an SSH
tunnel or open `docs/wiki/build/index.html` directly.

## Adding a page

1. Write the page under `docs/wiki/src/`.
2. Add it to `docs/wiki/SUMMARY.in.md`. The lines `@CRATES@` and `@SPECS@`
   are replaced by the generated lists; leave them in place.
3. Run `sh docs/wiki/build.sh`. `create-missing` is off, so a page listed in
   the summary but missing on disk fails the build instead of being created
   empty.

A new crate or spec needs no edit: `gen.sh` picks it up on the next build.

## Writing rules for this book

- Cite the source file or document for each claim.
- Mark live observations with their date, and say they are read-only.
- Put anything you could not confirm in [unconfirmed.md](../unconfirmed.md).
- Never write secret values. Name files under `/etc/op-dbus/secrets/`, never
  their contents.
- The container's signing key is the **perspective key**. Do not call it a
  voice key.

## Plugins not used

`docs/book.toml` (the older book) expects `mdbook-mermaid` and
`mdbook-linkcheck`. Neither was installed on antix1 on 2026-12-14, so this book
uses neither. Diagrams are drawn as text.
