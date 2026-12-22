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

Fields annotated with standard protobuf `[debug_redact = true]` are emitted with `&::core::format_args!("[REDACTED]")` by `protoc-gen-buffa`; `node scripts/dev/buffa-redact.mjs` (invoked by `node scripts/dev/proto-gate.mjs`) verifies that redaction, adds `Drop` and `Message::clear()` zeroization via `zeroize::Zeroize`, and rewrites struct-level `#[serde(default)]` to per-field `default,` attributes. `src/gen/` must not be hand-edited.

- `grdr_proto::api::inventory::CreateDeploymentKeyResponse.plaintext_token`: redacted and zeroized via `[debug_redact = true]` and `buffa-redact.mjs`.
- `grdr_proto::api::inventory::RenderMdmConfigRequest.enrolment_key`: not yet annotated with `[debug_redact = true]`; avoid logging raw `Debug` output.

## Related

- [`contracts/proto`](../../contracts/proto/): the `.proto` schema definitions and `buf.gen.yaml`.
- [`grdr-model`](../grdr-model/): domain types and proto conversions.
- [`grdr-server`](../../programs/grdr-server/): serves the `grdr.api` and `grdr.operator` Connect and REST APIs.
