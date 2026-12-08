<!-- SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0 -->

# Telemetry Kit Specification (`docs/spec/telemetry-kit/`)

This directory is the canonical integration contract for the Guardrails Agent Telemetry Kit (`grdr-kit`). It replaces the superseded engine host-contract folder (`docs/spec/host-contract/`) per `docs/design/26-embedding-oem-and-white-label.md` and `docs/decisions/ADR-0058-telemetry-kit-boundary.md`.

The telemetry kit observes AI coding agent activity on the endpoint and delivers typed events to the integrating security product. It evaluates no policies, enforces no rules, emits no verdicts, makes no network uploads, and holds no trust roots.

## Documents

| File | Scope |
|---|---|
| [`c-abi.md`](c-abi.md) | `libgrdr_kit` (`cdylib` + `staticlib`), generated `contracts/abi/grdr_kit.h`, C ABI exports, `grdr_kit_start` / `grdr_kit_connect` / `grdr_kit_subscribe` / `grdr_kit_stop` / `grdr_kit_version` / `grdr_kit_abi_version` / `grdr_kit_last_error`, ABI version negotiation, threading, callback lifetime, reentrancy, back-pressure, drop accounting, encodings, and macOS vendor Endpoint Security input |
| [`stream.md`](stream.md) | Out-of-process `grdr-kit-service`: named pipe / Unix domain socket listeners, deny-by-default `allowed_principals`, optional `require_signed_client`, `verify_server_peer` anti-squatting checks, and framed `KitHello`, `KitSubscribe`, `KitEvent` and `KitHealth` wire messages |
| [`status-codes.toml`](status-codes.toml) | Machine-readable status code table (`grdr_kit_status`) consumed by `contracts/abi/grdr_kit.h` and language bindings |
| [`contract.toml`](contract.toml) | Machine-readable document index for this specification |

## Event Package and Privacy Defaults

All kit events belong to the separate protobuf package `grdr.kit.v1alpha1` (`contracts/proto/grdr/kit/v1alpha1/`):

- **No verdict or backend fields:** `KitEnvelope` omits `organisation_id`, `lane`, `epoch`, `Integrity` hash chains, attribution grades, and `decision_id`. `KitEvent` reuses `grdr.event.v1alpha1` detail messages (`ExecAction`, `FileAction`, `McpAction`, `CredAction`, `NetAction`, `Source`) and `grdr.common.v1alpha1` enums and options (`DataClass`, `ContentKind`, `CaptureLevel`, `Redaction`, `ExecutableRef`), never embeds `grdr.event.v1alpha1.Action` (which carries `decision_id`), and has no import path to `grdr.decision`, `grdr.finding`, or `grdr.assurance`.
- **Event set:** `AgentDetected`, `AgentRemoved`, `SessionStarted`, `SessionEnded`, `PromptSubmitted` (metadata: digest, byte size, model, token counts, and optional content-classed prompt body), `ToolCall`, `McpCall` (server and tool identity), `FileAccess`, `SecretAccess`, `NetworkEgress`, and `KitHealth` (source gaps and per-subscriber drops). Every event carries `KitIdentity` (`agent_type_id`, `agent_instance_id`, session stack, `tool_call_id`, `pid`, `parent_pid`, `ExecutableRef`, user pseudonym).
- **Privacy (P8):** Every field passes the single shared capture filter (`grdr-model`) driven by `crates/grdr-schema/capture.toml` before queueing. The default capture level is `metadata`: prompt and tool-argument text are withheld, `Envelope`/`KitEnvelope.redaction` records `capture_level`, `withheld_classes`, and `withheld_fields`, and pseudonyms/digests use `HMAC-SHA256` with vendor-supplied keys from `KitConfig`. MCP `server_id` digests use domain-prefixed plain SHA-256 over the `design/04` section 3 inputs because the kit carries no organisation key.
- **Closure & crypto guarantees:** By `contracts/architecture.toml [kit]`, the kit closure never links `grdr-daemon`, `grdr-server`, `grdr-uplink`, `grdr-store-local`, `grdr-rel-*`, `grdr-lake`, `grdr-bus-*`, `grdr-saas`, `grdr-jobs`, `grdr-integrations`, `grdr-broker`, `grdr-sandbox-engine`, or `grdr-core`. Static archives contain no `aws-lc` (`aws-lc-rs` / `aws-lc-sys`) symbols: kit hashing and HMAC use pure Rust only.
- **Vendor-declared agents and native hooks:** Vendors declare custom agents and tool servers via a signed `AgentDeclaration` passed in `KitConfig`. `grdr-kit-hook` installs per agent through the reversible install journal and always returns the agent's native "no opinion" response with exit status `0`.
