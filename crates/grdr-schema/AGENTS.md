# grdr-schema

layer: 0   privilege: none   renders: none
surface: public   squad: core   trust core: no
stability: none yet (surfaces.toml arrives with #1122)
design: docs/design/03-system-architecture-and-modularity.md section 2; notes: none yet (first content #278)

## Purpose
The Cedar schema, error codes, limits, configuration schema, mappings and pack manifest schema, as data and generated constants (design/03 section 2). It never does I/O.

## Invariants
- Dependency edges: none yet. Every edge goes to a lower layer or is a same-layer edge of `architecture.toml` (`cargo metadata`; ARCH-001 once #1580 lands).
- No I/O, async runtime, clock or randomness; takes `now` and `entropy` (ARCH-003, ADR-0006).
- Builds for `wasm32-unknown-unknown` (ARCH-003): `cargo check --locked --target wasm32-unknown-unknown -p grdr-schema`.
- Checked or saturating arithmetic: `#![deny(clippy::arithmetic_side_effects)]` at the crate root (ADR-0022).
- No panic path in non-test code: the workspace clippy deny lints (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and the rest of the root table).
- No `unsafe`: the workspace lints forbid it.
- `mapping` (feature, default on) is the only user of `yaml_serde`; it does no I/O and reads only embedded manifests. A mapping rule is data in `mappings/`; `map_kit_event` reads only post-filter fields and never writes a verdict key (P8). Golden OCSF outputs live in `tests/kit/golden/` and are checked against `contracts/ocsf/`.
- Formats no text a person or an agent reads (`renders = "none"`).

## Allowed dependencies
Nothing below layer 0. Same-layer edges in architecture.toml: `grdr-proto`.

## How to test
- `cargo test --locked -p grdr-schema`
- Oracle: none yet; the crate has no behaviour (first content #278).
- Fuzz and differential targets: none yet: no code reads input (first content #278).

## Data classes
Reads: none yet. Writes: none yet (first content #278). Logs: LogSafe only.

## Limits
Bounds in contracts/limits.toml: none yet (contracts/limits.toml arrives with #279).

## Do not
- Write a `GRDR-` code literal by hand; codes come from `contracts/codes/` (ARCH-017).
