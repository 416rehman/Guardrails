# ADR-0058: Replace the embedded policy engine with the output-only agent telemetry kit

- Status: accepted
- Date: 2026-12-07
- Decided by: owner instruction and chief architect
- Spine: D-05, D-18, D-24, D-25, D-41, D-60, D-63, D-66, D-71, D-72, P5, P8, P9, P14, P17
- Requires: `#969` (`docs/design/26-embedding-oem-and-white-label.md`, `docs/spec/telemetry-kit/`); [ADR-0034](ADR-0034-c-headers-are-generated-by-each-ffi-crates-drift-test.md) (`tests/abi.rs` header generation); [ADR-0054](ADR-0054-engine-boundary-c-abi-adopted-by-rfc-0014.md) (superseded)
- RFC: not required for this architecture-pivot documentation and ADR baseline (`#969`); new public crate `grdr-kit` and protobuf package `grdr.kit.v1alpha1` ship as `experimental` `0.x` (`D-60`) and follow `buf breaking` / ABI drift gates
- Work items: `#969` (root of epic `#997`; `#480` to `#483` closed as not planned)

## Context

Guardrails previously specified an L3 embedded policy engine (`grdr.embed.v1alpha1`, `grdr_core::engine`, and the engine FFI/WebAssembly/fast-path engine boundary of [ADR-0054](ADR-0054-engine-boundary-c-abi-adopted-by-rfc-0014.md), [ADR-0037](ADR-0037-the-fast-path-rust-surface-adopted-by-rfc-0005.md), and `docs/spec/host-contract/`). None of `grdr_core::engine` was shipped, and partner feedback plus owner direction established that security and EDR vendors want Guardrails to offload AI-agent collection and hand them typed telemetry events so their own products decide what to alert on, map, or block (`#969`).

Accordingly, issues `#480`, `#481`, `#482`, and `#483` (engine C library, fast-path C library, Wasm engine, and engine sidecar) are closed as not planned, and profile L3 in [`docs/design/26-embedding-oem-and-white-label.md`](../design/26-embedding-oem-and-white-label.md) is replaced by the **agent telemetry kit** (`grdr-kit`).

## Decision

1. **Supersede ADR-0054 and engine-embedding clauses.** [ADR-0054](ADR-0054-engine-boundary-c-abi-adopted-by-rfc-0014.md) is superseded in full. Engine-embedding clauses in [ADR-0001](ADR-0001-decisions-are-adrs-and-public-surfaces-change-by-rfc.md) line 17, [ADR-0005](ADR-0005-five-layers-and-the-initial-crates.md) line 17, [ADR-0034](ADR-0034-c-headers-are-generated-by-each-ffi-crates-drift-test.md), [ADR-0037](ADR-0037-the-fast-path-rust-surface-adopted-by-rfc-0005.md) line 29, [ADR-0045](ADR-0045-daemon-os-calls.md) line 13, [ADR-0055](ADR-0055-grdr-strings-language-token-runtime-adopted-by-rfc-0017.md) lines 50, 84, and 98, and [ADR-0056](ADR-0056-repository-root-hierarchy.md) lines 12 and 34 are updated or superseded as recorded in each amended ADR and in [`docs/design/26`](../design/26-embedding-oem-and-white-label.md).

2. **Output-only telemetry boundary (no decisions, policy, or uplink).** The telemetry kit emits typed observations and never evaluates Cedar policy, loads floor tables or content packs, computes verdicts/findings/assurance, or opens network uplinks. What is out of the kit stays out: verdicts, policy, floors, content packs, rule updates, and any network uplink.

3. **Separate verdict-free event package (`grdr.kit.v1alpha1`).** Kit events use a separate protobuf package `grdr.kit.v1alpha1` (`crates/grdr-kit-schema`) whose `KitEnvelope` cannot carry `DecisionRecord`, `Finding`, `AssuranceRecord`, `decision_id`, `lane`, `organisation_id`, or `Integrity` chain fields. Payloads reuse `grdr.event` detail messages (`ExecAction`, `FileAction`, `McpAction`, `CredAction`, `NetAction`, `Source`) and `grdr.common` enums and options (`DataClass`, `ContentKind`, `CaptureLevel`, `Redaction`, `ExecutableRef`) without copying them, never embed `grdr.event.v1alpha1.Action`, and have zero import path to `grdr.decision`, `grdr.finding`, or `grdr.assurance`. The event set is `AgentDetected`, `AgentRemoved`, `SessionStarted`, `SessionEnded`, `PromptSubmitted`, `ToolCall`, `McpCall`, `FileAccess`, `SecretAccess`, `NetworkEgress`, and `KitHealth`, each carrying `KitIdentity` (`agent_type_id`, `agent_instance_id`, session stack, `tool_call_id`, `pid`, `parent_pid`, `ExecutableRef`, user pseudonym).

4. **Privacy defaults (`P8`) and keyed digests.** Every field traverses one shared capture filter (`grdr-model::capture_filter`) driven by `crates/grdr-schema/capture.toml` (`default = "metadata"`, withholding prompt and tool-argument text by default) before queueing. Pseudonyms and digests are `HMAC-SHA256` under vendor-supplied keys; MCP `server_id` digests use domain-prefixed plain SHA-256 over the `design/04` section 3 inputs because the kit carries no organisation key.

5. **Native pass-through hook delivery and vendor declarations.** `programs/grdr-kit-hook` wraps `grdr-hook-capture`, delivers bounded frames to `grdr-kit`'s local peer-checked endpoint within `kit.kit_hook_send_timeout_ms`, and always returns the agent's native "no opinion" answer (`observe_response`, exit `0`). Vendor-added agents and tool servers enter via a signed `AgentDeclaration` passed in `KitConfig` (`#386`, `#329`), never per-agent code.

6. **macOS tier-1 sources and vendor ES input.** Apple binds Endpoint Security and Network Extension entitlements to an extension's Team ID and bundle identifier (`D-18`), so vendors cannot run Loonaro's signed system extension. The kit runs macOS tier-1 sources (`MacOsTier1EventSource`, process probes, FSEvents, `grdr-kit-hook`), reports unavailable sources in `KitHealth`, and provides a declared input hook (`Kit::ingest_macos_es_event`) for entitled EDR vendors.

7. **Replaced contract path (`docs/spec/telemetry-kit/`).** `docs/spec/host-contract/` is replaced by [`docs/spec/telemetry-kit/`](../spec/telemetry-kit/README.md) (`c-abi.md`, `stream.md`, `status-codes.toml`, `contract.toml`). It specifies `libgrdr_kit` (`cdylib` + `staticlib`, generated `contracts/abi/grdr_kit.h` via `grdr-cabi-testkit` `tests/abi.rs`, `expected_abi`, `catch_unwind`, single delivery thread, non-deadlocking `grdr_kit_stop`, bounded gap-counted queues, protobuf/JSON/OCSF encodings) and `programs/grdr-kit-service` (`grdr_kit_connect` over named pipe or Unix socket with deny-by-default `allowed_principals`, optional `require_signed_client`, `verify_server_peer`, `KitHello`, `KitSubscribe`, `KitEvent`, `KitHealth`). Bindings ship for Rust (`grdr-kit`), C (`grdr_kit.h`), Go (`sdk/go/grdr-kit`), and .NET (`Grdr.Kit`) at `0.x` `experimental` (`D-60`).

8. **Closure enforcement and zero `aws-lc` symbols in static links.** `contracts/architecture.toml` replaces `ffi_crates` with `[kit]` (`roots = ["grdr-kit"]`, `forbidden = [...]` naming daemon, server, uplink, stores, bus, broker, sandbox engine, and `grdr-core`), enforced by `scripts/check-architecture.mjs` alongside `security/deny.embedded.toml`. Static kit libraries link no `aws-lc` (`aws-lc-rs` / `aws-lc-sys`) symbols: kit hashing and HMAC use pure Rust only, and `cdylib` exports are checked against `contracts/abi/grdr_kit.abi.json`.

## Enforced by

- `scripts/check-architecture.mjs` (`[kit]` forbidden-crate closure check + `--self-test`, `D-72` Rust-only native code check) and `cargo deny --config security/deny.embedded.toml`.
- `grdr-kit-schema` descriptor parity and no-verdict-reachability tests; `buf breaking` (`FILE`) over `contracts/proto/grdr/kit/`.
- `crates/grdr-kit/tests/abi.rs` via `grdr-cabi-testkit` (`contracts/abi/grdr_kit.h`, `grdr_kit.abi.json`), release symbol checks, Go/.NET `--check` drift gates (`sdk/tools/generate.mjs --check`), `sdk/conformance/kit-events/`, `agent_conformance.rs`, and 3-OS `e2e.rs`.
- `D-63` two-model high-tier review on `crates/grdr-kit` ABI `unsafe`, `programs/grdr-kit-service/**`, and `programs/grdr-kit-hook` local endpoint enforcement.

## Consequences

- Security and EDR vendors integrate via `grdr_kit_start` / `grdr_kit_connect` / `grdr_kit_subscribe` / `grdr_kit_stop` (or Go / .NET equivalents) with zero policy coupling, zero `aws-lc` symbol conflicts, and zero risk of verdict/rule regressions.
- Collection crates (`grdr-discover`, `grdr-hook-capture`, `grdr-sensor-host`, `grdr-session-join`, `grdr-mcp-relay`, `grdr-model::capture_filter`, `grdr-kit-schema`, `grdr-schema::mapping`) cleanly serve both the Guardrails daemon/server and the telemetry kit without duplicating discovery, capture, or OCSF mapping logic (`P17`).
- Partners seeking full Guardrails policy enforcement continue to use `L2` (hook broker), `L5` (targeted sensor + server), or `L6` (co-brand / rebuilt white-label) per [`docs/design/26`](../design/26-embedding-oem-and-white-label.md).

## Alternatives rejected

- Continuing L3 embedded policy engine (`ADR-0054`): rejected by owner instruction; vendors own decisions and want Guardrails to offload agent collection into typed events only.
- Exposing `grdr.event.v1alpha1.Event` directly to kit subscribers: rejected because it pulls `DecisionRecord`, `Finding`, `AssuranceRecord`, `decision_id`, tenant ids, lanes, and integrity hash chains into the kit surface.
- Requiring C/C++ shim headers or linking `aws-lc-sys` in static `libgrdr_kit`: violates `D-72` and risks symbol collisions with vendor TLS stacks.

## Revisit when

- An external pilot vendor completes production evaluation and conformance (`EM-19`) to trigger the `D-60` stability review for promoting `grdr.kit.v1alpha1`, `grdr-kit`, and the C ABI from `0.x` `experimental` to `beta`/`stable`.
