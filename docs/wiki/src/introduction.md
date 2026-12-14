# 3tched: Book and Wiki

This book is the guide and wiki for **3tched**, the system built in the
`3tchedDbus` repository (historically `op-dbus` / `odbus-verified`).

It has four parts:

- **Guide**: what 3tched is, how the repository is laid out, how to build it,
  and the branch rules every contributor follows.
- **Architecture wiki**: one page per subsystem (the door and runtime, the
  schema and sealed blobs, identity, 3tchedFS, cognitive functions, the audit
  chain, compliance, networking, storage, chat and the retired MCP surface).
- **Operations**: the antix1 host, its runit services and paths, and golden
  releases.
- **Reference**: a generated page for every crate, the Kiro specs, a glossary
  and a list of claims this book could **not** confirm.

The **Library** section at the end pulls the repository's existing documents
into the book unchanged, so nothing has been rewritten or moved.

## How to read the claims here

Every page cites the source file or document it was written from. Three kinds
of statement appear:

- **Source**: what the code or a checked-in document says. Source is not proof
  that something is deployed or working.
- **Observed (date)**: something read on the live antix1 host on that date,
  read-only. It can be out of date.
- **Unconfirmed**: a claim the author could not check. These are collected in
  [What this book could not confirm](unconfirmed.md).

Where this book and `AGENTS.md` disagree, `AGENTS.md` and the source win.

## Building this book

```sh
sh docs/wiki/build.sh              # regenerate reference pages, then build
sh docs/wiki/build.sh serve 3000   # live preview on http://127.0.0.1:3000
sh docs/wiki/build.sh --api op-cognitive op-identity   # optional cargo doc
```

See [About this book](guide/this-book.md) for how the generated pages work.
