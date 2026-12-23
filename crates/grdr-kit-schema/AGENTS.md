# grdr-kit-schema

layer: 0   privilege: none   renders: none
surface: public   squad: ecosystem   trust core: no
stability: experimental (contracts/surfaces.toml)
design: docs/design/26-embedding-oem-and-white-label.md section 2; docs/design/04-event-model-and-schemas.md sections 4, 11, 13, 15

## Purpose
Holds the `grdr.kit.v1alpha1` prost wire types and ProtoJSON codecs for the output-only telemetry kit (`ADR-0058`). It never defines or links engine IPC types, policy evaluation, verdicts, findings, or assurance records, and never performs I/O.

## Invariants
- Never depend on `grdr-proto`, `grdr-core`, `grdr-model`, `grdr-wire`, `grdr-crypto`, or any Layer 1-4 crate (`contracts/architecture.toml`, tested via `cargo tree`).
- Descriptor parity tests (`tests/descriptor_parity.rs`) hold every message, field tag, field `data_class`, `content_kind`, enum `wire_name`, and transitive reachability isolation from `grdr.decision`, `grdr.finding`, `grdr.assurance`, and `grdr.event.v1alpha1.Action` against the descriptor set that `build.rs` compiles from `contracts/proto` (the same `crates/grdr-proto/build_descriptor.rs` that `grdr-proto` uses; no dependency edge).
- Builds for `wasm32-unknown-unknown`: `cargo check --locked --target wasm32-unknown-unknown -p grdr-kit-schema`.
- Checked or saturating arithmetic via `#![deny(clippy::arithmetic_side_effects)]`, `#![forbid(unsafe_code)]`, and zero panic paths in non-test code.
- Formats no operator or user-facing text (`renders = "none"`).

## Allowed dependencies
Nothing below layer 0. Same-layer edges in `contracts/architecture.toml`: none.

## How to test
- `cargo test --locked -p grdr-kit-schema`
- Oracle: the descriptor set `build.rs` compiles from `contracts/proto`, kit files included.
- Fuzz and differential targets: none (wire deserialization via generated `prost` + `serde_json` codecs).

## Data classes
Models `structural`, `derived`, `identifier`, `content.argument`, and `content.body` fields matching `grdr.kit.v1alpha1` protobuf options; performs no disk, network, or log output.

## Limits
Bounds live in `contracts/limits.toml`; schema crate itself imposes no runtime buffers or I/O caps.

## Do not
- Depend on `grdr-proto` or expose `Verdict`, `DecisionRecord`, `Finding`, `AssuranceRecord`, `Action`, or engine IPC messages.
- Serialize non-zero kit enums as uppercase protobuf variant names when a `wire_name` exists; ProtoJSON outputs `wire_name`.
