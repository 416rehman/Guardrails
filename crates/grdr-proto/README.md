# grdr-proto

The Rust protobuf types, descriptors, and canonical proto3 JSON helpers for every message Guardrails sends over a network or between its programs.

## Who uses it

Contributors working on the server, the web console, the SDK/wire layer, or the endpoint programs. If you only run Guardrails, you never touch this crate directly.

## What it holds

- Generated Buffa types (`src/gen/`, emitted by `protoc-gen-buffa` via `buf generate`), exposed as:
  - `api`: the nine `grdr.api.<area>.v1alpha1` service packages (`overview`, `inventory`, `operations`, `policy`, `activity`, `response`, `surfaces`, `tenancy`, `verdict`).
  - `operator`: the isolated `grdr.operator.v1alpha1` Operator Plane messages, kept separate from `api`.
  - `common`: shared enums, `ErrorInfo`, `ErrorDetail`, `PageInfo`, `RevisionMeta`, method option descriptors (`MethodDescriptor`), and generated enum filter tables (`common::enum_tables`).
- Canonical proto3 JSON validation and decoding (`proto3_json`): rejects unknown JSON keys, accepts both `lowerCamelCase` and `snake_case` field keys, validates against the embedded descriptor set, and supports strict enum checking alongside temporary pre-`#941` `(wire_name)` compatibility.
- Dynamic `(wire_name)` enum resolution (`wire_lookup`) driven by descriptor metadata rather than hand-written match tables.
- Committed schema descriptor set (`descriptors/proto.binpb`) and unknown binary field helpers (`unknown_fields`) so offline Cargo builds never invoke `buf` or `protoc`.
- Transitional canonical and internal IPC structs (`canonical`), scoped to `#938`.

The source of truth for all message shapes is [`contracts/proto/`](../../contracts/proto/). Integration tests in [`tests/descriptor_parity.rs`](tests/descriptor_parity.rs) fail if committed code or `descriptors/proto.binpb` drift from the `.proto` sources.

## Use it

Inside the workspace:

```toml
grdr-proto = { workspace = true }
```

Run its tests and wasm32 check:

```sh
cargo test -p grdr-proto --locked
cargo check --target wasm32-unknown-unknown -p grdr-proto --locked
```

When editing `.proto` files under `contracts/proto/`, regenerate committed Rust sources and descriptors:

```sh
node scripts/dev/proto-gate.mjs
```

## Status

Service packages are at version `v1alpha1`, so field names and shapes can still change before a stable release.

### Secret-bearing generated messages

`protoc-gen-buffa` currently emits plain `Debug` implementations with no `Drop` zeroization or `debug_redact` option, and `src/gen/` must not be hand-edited because `node scripts/dev/proto-gate.mjs` checks for generated drift. Until Buffa codegen supports redaction/zeroization (or callers wrap them in `Zeroizing` / redacted types), avoid logging raw `Debug` output for:

- `grdr_proto::api::inventory::CreateDeploymentKeyResponse.plaintext_token` (also addressed in parallel by PR `#1236`)
- `grdr_proto::api::inventory::RenderMdmConfigRequest.enrolment_key`

## Related

- [`contracts/proto`](../../contracts/proto/): the `.proto` schema definitions and `buf.gen.yaml`.
- [`grdr-model`](../grdr-model/): domain types and proto conversions.
- [`grdr-server`](../../programs/grdr-server/): serves the `grdr.api` and `grdr.operator` Connect and REST APIs.
