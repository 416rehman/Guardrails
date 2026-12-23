# grdr-proto

The Rust types for every message that Guardrails sends over a network or between its own programs.

## Who uses it

Contributors working on the server, the web console or the endpoint programs. If you only run Guardrails, you never touch this crate.

## What it holds

- The API messages for each service the server offers: overview, inventory, verdicts, policy, sessions, response, tenancy, operator and surfaces (`src/api/`).
- Shared enums, identifiers and resources used by all of them (`src/common/`).
- Activity reads (`api::activity`): `Lens`, `ActivityEvent`, the `ActivityService` and `SavedViewService` messages, and `common::Coverage`, which every Activity answer carries. The field options `groupable`, `facet`, `bubbleup` and `rollup` (`common::Grouping`, `FacetVisibility`, `RollupGrain`) say how each `ActivityEvent` field may be used.
- A compiled descriptor of the schema, built from `contracts/proto/` every time the crate builds (nothing is committed), and code to keep unknown fields intact when a message is read and written again.

The source of truth for the message shapes is the `.proto` files in [`contracts/proto/`](../../contracts/proto/). This crate follows them. A test (`tests/descriptor_parity.rs`) fails when the two drift apart.

## Use it

Inside the workspace:

```toml
grdr-proto = { workspace = true }
```

Run its tests:

```sh
cargo test -p grdr-proto --locked
```

## Status

Every service package is at version `v1alpha1`, so field names and shapes can still change before a stable release.

## Related

- [`contracts/proto`](../../contracts/proto/): the message definitions.
- [`grdr-model`](../grdr-model/): the plain data types the rest of the code uses, converted to and from these messages.
- [`grdr-server`](../../programs/grdr-server/): serves these messages to the web console.
