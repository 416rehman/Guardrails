# grdr-schema-lint

A checker for the project's contract files: the Protobuf definitions, the Cedar schemas and policies, the vocabulary and the pack manifests. It also regenerates the field registry.

## Who uses it

Contributors and CI. Customers never run it.

## What it checks

- The `.proto` files match the compiled descriptor, and the field, map and option rules hold.
- SL14: a person identifier (`data_class` identifier) is never groupable, faceted, bubbleup or rolled up, nor sortable in a message with groupable fields, and a content field carries no analytic option at all (`filterable`, `sortable`, `groupable`, `facet`, `bubbleup`, `rollup`).
- The Cedar schemas and policies parse and validate, and the runtime schema declares every `ScheduleContext` field the engine fills.
- The vocabulary file is used consistently.
- The capture-level table is well formed.
- Pack manifests and compliance evidence queries are safe to run (`check`).
- The workspace Cargo manifests, build scripts and library roots (`manifests`).
- `compare` compares the schemas of two checkouts for compatibility.

## Use it

Run from the repository root.

```sh
cargo run -p grdr-schema-lint -- check              # all lints (the default)
cargo run -p grdr-schema-lint -- regenerate         # rewrite fields.json, registry.rs and capture.rs
cargo run -p grdr-schema-lint -- capture --check
cargo run -p grdr-schema-lint -- registry --check
cargo run -p grdr-schema-lint -- manifests
cargo run -p grdr-schema-lint -- compare --base <dir> --head <dir>
```

Exit code 0 means clean, 1 means findings were reported, 2 means the tool could not run.

## Related

- [`contracts/`](../../contracts/): what it checks.
- [`grdr-schema`](../grdr-schema/): holds the generated registry.
