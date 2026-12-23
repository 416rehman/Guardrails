# ADR-0060: The protobuf descriptor set and the generated reference pages are built, not committed

- Status: accepted
- Date: 2026-12-22
- Decided by: chief architect
- Spine: D-38, D-60, P14, P17
- Requires: [ADR-0052](ADR-0052-grdr-common-v1alpha1-options-and-sp1-crates-adopted-by-rfc-0006.md)
- RFC: not required: no public contract changes; the `.proto` sources and the descriptor content are unchanged
- Work items: #1432

## Context
Two generated files were committed although each is a pure function of a committed source: `crates/grdr-proto/descriptors/proto.binpb` (from `contracts/proto/`) and `docs/product/reference/_generated/error-codes.md` (from `contracts/codes/registry.toml`). On 2026-12-21, 26 open pull requests conflicted with `main`: 22 in the error-code page and 16 in the binary descriptor, which git cannot merge. Each conflict cost a regenerate, a push and a CI run, and was never a real disagreement.

[ADR-0052](ADR-0052-grdr-common-v1alpha1-options-and-sp1-crates-adopted-by-rfc-0006.md) section 4 required the descriptor to be regenerated in the same pull request on every `proto/` change. That rule made every proto change touch the same blob.

## Decision
1. `grdr-proto` and `grdr-kit-schema` compile `contracts/proto` into the descriptor set in their `build.rs`, with the pure-Rust `protox` compiler, keeping imports and source info as the `buf` output did. Readers use `include_bytes!` on `$OUT_DIR/proto.binpb` or the public `grdr_proto::descriptor::FILE_DESCRIPTOR_SET_BYTES`. `grdr-kit-schema` keeps no dependency edge to `grdr-proto` (ADR-0058): both build scripts include one source file, `crates/grdr-proto/build_descriptor.rs`.
2. `scripts/check-docs-gen.mjs` writes the reference pages under `docs/product/reference/_generated/`, which is ignored by git. `node scripts/check-docs.mjs` writes them before it reads the docs tree. The drift check is replaced by two checks: every source parses, and two runs of the generator give identical output.
3. `scripts/dev/proto-gate.mjs` no longer builds a descriptor. `buf lint` and `buf breaking` read the sources, and a source that does not compile fails every `cargo build` of the two crates.
4. A generated file stays committed only when it has a reader outside the build or is a per-file output that conflicts only where its source does: the OpenAPI descriptions under `contracts/proto/gen/openapi/`, the SDK and interface catalogue outputs, and the enum tables that web code reads.

## Enforced by
- `scripts/dev/generated-files.test.mjs`: none of the named files is tracked, the generated docs folder is ignored, and two synthetic branches that each add an error code and change a `.proto` conflict only in source files.
- `scripts/dev/proto-gate.test.mjs`: the gate never writes a descriptor set.
- `crates/grdr-proto/tests/descriptor_parity.rs` and `crates/grdr-kit-schema/tests/descriptor_parity.rs`: the built descriptor matches the Rust codecs and method tables.

## Consequences
- Adding an error code or changing a `.proto` file can no longer conflict through a generated file.
- A build host needs no `buf` to compile or test Rust; `buf` stays the lint and compatibility tool of the gate.
- `protox` and its closure are admitted as build-time dependencies in `security/supply-chain/admissions.toml`.

## Alternatives rejected
- A `build.rs` that runs `buf`: needs a downloaded Go binary at compile time.
- Keeping the file and adding a merge driver: every clone and every CI job would need the driver installed.
