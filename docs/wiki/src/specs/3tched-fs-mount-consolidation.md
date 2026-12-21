# 3tchedFS mount consolidation — requirements

Spec `3tched-fs-mount-consolidation`, source `.kiro/specs/3tched-fs-mount-consolidation/` (design.md, requirements.md, tasks.md).

## Introduction

##### Feature Summary

Consolidate the fragmented 3tchedFS filesystem plugin, fuse schema plugin, and mount helper into a single unified filesystem that serves both the 3tched surface (our code) and the threetched surface (ZeroClaw binary) through one binary with a `--surface` flag.

##### Problem Statement

The current codebase has three overlapping pieces that serve the filesystem purpose:

1. **`fuse.rs`** — the libfuse plugin (`PLUGIN_NAME = "fuse"`), a generated schema for the libfuse C library with filesystem projection methods (contract, protocol, invocation convention)
2. **`_3tched_fs.rs`** — the original 3tchedFS plugin (`PLUGIN_NAME = "_3tched_fs"`, inventory registered as `fuse`), commented-out as "replaced by fuse" but still contains contract types, schema generation, and dispatch logic
3. **`mount-3tchedfs`** — a shell helper that reads mount source/target to select `--exclude-plugin` vs `--include-plugin` and then checks view.json for the presence of a plugin ID, but checks for `_3tched_fs` in the source version while the installed version checks `tched_fs`

The session found that `fuse.rs` and `_3tched_fs.rs` share approximately 126 identical non-comment lines for the filesystem contract (ContractDescriptor, FilesystemContract, FilesystemProtocol, Invocation). The `--surface` flag concept was proposed to let one binary mount either the 3tched or threetched surface, but was never implemented or specified.

##### Scope

**In scope:**
- One filesystem binary with `--surface` flag selecting between 3tched and threetched surfaces
- One filesystem plugin with consolidated schema
- Mount helper that correctly identifies and validates the mounted surface
- Naming consistency across all components

**Out of scope:**
- The libfuse type generation itself (that remains in `fuse.rs` as a separate concern)
- The threetched plugin itself (that is the ZeroClaw binary-backed plugin; this spec only concerns its mount/fuse projection)
- The existing `--fs-name` behavior (which filters plugins rather than selecting a surface)
- Any changes to the sealed blob catalog format or signing

##### Architecture Decisions (from Grok session turns 37–48)

- **Two surfaces**: 3tched (our code) and threetched (ZeroClaw binary), each with one FUSE mount (3tched_fs and threetched_fs)
- **Fuse is NOT a surface** — it is the libfuse engine under both mounts
- **One filesystem binary** with a `--surface` flag: `--surface 3tched_fs` or `--surface threetched_fs`
- **One consolidated plugin** for the filesystem projection (contract, protocol, invocation)
- **Naming**: The consolidated plugin name shall be `threetched_fs` (user specified `threetched_fss` as an intermediate name, corrected to `threetched_fs`)

---

## Design sections

- 0. Architecture Overview
- 1. File-by-file Design
- 2. Data Flow
- 3. SHM Representation Changes (R9)
- 4. Security Considerations
- 5. Error Handling
- 6. Performance Impact
- 7. Migration Path

