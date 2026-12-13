<!-- SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0 -->

# grdr-kit-schema

Telemetry-only protobuf and ProtoJSON wire types for the Guardrails Agent Telemetry Kit (`grdr.kit.v1alpha1`).

## Scope

- Typed kit events delivered to security vendors: `AgentDetected`, `AgentRemoved`, `SessionStarted`, `SessionEnded`, `PromptSubmitted`, `ToolCall`, `McpCall`, `FileAccess`, `SecretAccess`, `NetworkEgress`, and `KitHealth`.
- Shared `KitEnvelope` and `KitIdentity` headers without tenant organisation IDs, audit lanes, integrity hash chains, attribution grades, or verdict fields.
- Hand-written `prost` codecs mirroring `contracts/proto/grdr/kit/v1alpha1/` and the reused `grdr.common.v1alpha1` and `grdr.event.v1alpha1` detail types (`Source`, `Redaction`, `ExecutableRef`, `PathRef`, `ExecAction`, `FileAction`, `McpAction`, `CredAction`, `NetAction`) without linking `grdr-proto`, engine IPC commands, or verdict types.
- ProtoJSON serialization that emits enum values as canonical wire-name strings, IDs and digests as strings, and `google.protobuf.Timestamp` values as RFC 3339 UTC strings with nanosecond precision.

## Verification

- `cargo test --locked -p grdr-kit-schema`
- `cargo check --locked --target wasm32-unknown-unknown -p grdr-kit-schema`
- `cargo run -p grdr-schema-lint -- check`
