# grdr-proto

layer: 0   privilege: none   renders: none
surface: public   squad: core   trust core: no
stability: none yet (surfaces.toml arrives with #1122)
design: docs/design/03-system-architecture-and-modularity.md section 2, docs/decisions/ADR-0052, docs/decisions/ADR-0058

## Purpose
Generated Rust protobuf and Connect types for `grdr.common.v1alpha1`, `grdr.api.*`, and `grdr.operator.v1alpha1` (`src/gen/`, emitted by `protoc-gen-buffa` and `protoc-gen-buffa-packaging`), re-exported as `generated`, `common`, `api`, and an isolated `operator` module. It pairs the generated code with the committed `descriptors/proto.binpb` descriptor set, descriptor-backed proto3 JSON validation (`src/proto3_json.rs`), dynamic `(wire_name)` lookup (`src/wire_lookup.rs`), generated enum tables (`src/common/enum_tables.rs`), and transitional `src/canonical/` types scoped to `#938`. It holds no business logic and never does I/O.

## Invariants
- Offline Cargo builds read only committed `src/gen/` and `descriptors/proto.binpb`; `build.rs` does not invoke `buf` or `protoc` (ADR-0052).
- `api` and `operator` stay in separate modules (`grdr_proto::api` vs `grdr_proto::operator`) with no shared re-exports across realms.
- `proto3_json` rejects unknown JSON fields unconditionally in production, accepts both `lowerCamelCase` and `snake_case` field keys, and preserves unknown binary protobuf fields via Buffa `UnknownFields`. While `#941` is open, `ProtoJsonOptions::server_pre_941_compat()` translates legacy `(wire_name)` enum strings (exit tracked by #1200); strict enum-only mode is enforced by `ProtoJsonOptions::strict()`.
- Builds for `wasm32-unknown-unknown` (ARCH-003): `cargo check --locked --target wasm32-unknown-unknown -p grdr-proto`.
- Checked or saturating arithmetic: `#![deny(clippy::arithmetic_side_effects)]` at the crate root (ADR-0022).
- No panic path in non-test code: the workspace clippy deny lints (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and the rest of the root table).
- No `unsafe`: the workspace lints forbid it.
- Formats no text a person or an agent reads (`renders = "none"`).
- Its protobuf codecs are the decoder ARCH-004 admits in every privileged closure (`architecture.toml` `[[arch004.decoder]]`).

## Allowed dependencies
`buffa`, `buffa-types`, `prost`, `prost-types`, `serde`, `serde_json`, `thiserror`, `tracing`. No I/O, async runtime, or upper-layer crate edges.

## How to test
- `cargo test --locked -p grdr-proto`
- `cargo check --locked --target wasm32-unknown-unknown -p grdr-proto`
- `node scripts/dev/proto-gate.mjs` (validates `buf lint`, pinned codegen idempotency, and `descriptors/proto.binpb`)

## Data classes
Reads and preserves classifications in `descriptors/proto.binpb`. Logs: LogSafe only.

## Limits
Bounds such as `DEFAULT_MAX_JSON_DEPTH` live in `src/proto3_json.rs`.

## Do not
- Hand-edit files under `src/gen/`, `src/common/enum_tables.rs`, or `descriptors/proto.binpb`; edit `.proto` definitions under `contracts/proto/` and regenerate via `buf generate` / `node scripts/dev/proto-gate.mjs`.
- Add hand-written `grdr.api.*` or `grdr.operator.*` message/enum structs or hand-maintained enum `match` tables instead of `grdr_proto::wire_lookup`.
- Add `src/canonical/` dependencies outside existing canonical callers scoped to `#938`.
