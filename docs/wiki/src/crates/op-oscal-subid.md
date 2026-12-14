# op-oscal-subid

> OSCAL subid registry taxonomy: the single source of truth for subid categories, component types and subid validation

| | |
|---|---|
| Path | `crates/op-oscal-subid` |
| Package | `op-oscal-subid` |
| Workspace member | yes |
| Source lines | 426 |
| Entry | `crates/op-oscal-subid/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

OSCAL subid registry taxonomy — the single source of truth.

This crate is owned by the OSCAL subid registry plugin
(`op_plugins::state_plugins::oscal_subid_registry`), which re-exports
[`OscalSubidCategory`] as its own. It lives in its own crate only because
`op-plugins` depends on `op-blob` and `op-plugin-lint`, so those crates
cannot depend on the plugin directly without a dependency cycle.

Every other copy of the taxonomy (`op-plugins` `common::oscal`,
`op_blob::subid`, `op-plugin-lint`'s subid check) re-exports from here.
Change the vocabulary here and nowhere else.

Every artifact carries a dual identifier: a stable `uuid` and a
human-readable `subid` operational taxonomy key (AGENTS.md §4a):

```text
<category>.<component-type>.<subject>.<verb>[.<facet>][@vN]
```

The paired immutable `uuid` and compliance mappings live in metadata, never
in the subid string.

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_oscal_subid` rustdoc](../api/op_oscal_subid/index.html).
The link works only after that build; `cargo doc` is not run by default.

