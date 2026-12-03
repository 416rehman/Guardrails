# RFC-0018: Local Sensor Ingest

- **Status:** Draft
- **Author:** Guardrails Contributors
- **Date:** 2026-12-02
- **Governing Design Docs:** [11, Endpoint engineering](../docs/design/11-endpoint-engineering.md), [07, Control points and hook broker](../docs/design/07-control-points-and-hook-broker.md) (`D-14`, `D-31`, `P8`, `P13`, `P14`)
- **Affected Surfaces:** `crates.grdr-wire` and `protocols.wire` in [contracts/surfaces.toml](../contracts/surfaces.toml)
- **Work Item:** [#208](https://github.com/416rehman/Guardrails/issues/208)

## 1. Summary

Out-of-process sensors need a dedicated local IPC channel to submit observations to `grdr-daemon` and receive a Verdict and signed Receipt ID through the shared decision and audit pipeline. Adding a dedicated `EndpointServiceKind::SensorIngest` service lets the daemon apply stricter peer admission, credit gating, and observation normalization than the interactive hook `decide` channel without changing existing hook semantics.

## 2. Motivation and Goals

- Native browser bridges, IDE plug-ins, and out-of-process OS sensors run outside the daemon process and need a local transport boundary to submit `ControlPoint::Sensor` observations.
- Existing `decide` callers include agent processes themselves, whereas `sensor-ingest` must reject processes inside agent lineage before completing channel setup.
- Explicit non-goals: this RFC does not add a network listener, does not grant administrative control over the daemon, and does not alter `decide` or `local` wire behavior.

## 3. Detailed Design

- **Wire and endpoint resolution:** Add `EndpointServiceKind::SensorIngest = 6` to the `HelloFrame` service enum. Resolve `sensor-ingest.sock` in the profile's Unix runtime directory and the `sensor-ingest` suffix in the Windows named-pipe namespace. `Profile::Protected` refuses CLI and environment endpoint overrides.
- **Pre-`Ready` peer and lineage admission:** Reuse versioned framing and OS peer verification. After reading `HelloFrame` and verifying protocol version, service, profile, and nonce, the daemon verifies the kernel peer hold (including process start-time match and live `pidfd` / peer token verification) and evaluates full parent-chain ancestry against the signed agent catalogue and script-interpreter list within the `contracts/limits.toml` `lineage_query_timeout_ms` budget before sending `ReadyFrame`. Refused peers receive a redacted pre-`Ready` `ErrorFrame` and `peer_auth::open` returns a typed `Refusal` without exposing `ReadyFrame` metadata.
- **Caller boundaries by profile:**
  - `Profile::User`: Unix socket mode `0o600` (same-user UID only); Windows named pipe `UserSession` DACL admitting only the current user SID at Medium integrity or higher, rejecting AppContainer callers.
  - `Profile::Protected`: Unix socket mode `0o660` restricted to `root` or the daemon UID; Windows named pipe `ProtectedService` DACL with `PipeMandatoryLabel::High`, rejecting AppContainer callers and admitting only `SYSTEM`, the daemon service SID, or an elevated local administrator.
- **Back-pressure and observation normalization:** `SensorIngest` applies `ChannelCreditPolicy::CreditGatedObservations` so `DecideRequest` observations consume wire `CreditFlow` credits (while `Decide` remains unblockable), complemented by a daemon-side token bucket sized from `DEFAULT_INITIAL_CREDIT` and `contracts/limits.toml` `spine_interval_s`. Before evaluation, the daemon validates `action_class`, rejects non-empty `raw_payload`, enforces `cri_field_max_bytes` / `seccheck_line_max_bytes` and NUL-free text bounds, forces `ControlPoint::Sensor`, defaults empty `agent`/`tool_name`/`session_id` to `os-sensor`/`Sensor`/`sensor`, scopes `session_id` to a hash-tagged caller principal (`sensor:<hash>:<session>`), and prevents external sensor observations from matching or consuming `Once` or finite-use interactive Grants.
- **Dynamic content alignment (`P14`):** Agent names, command-line markers, script interpreters, and timeout/size bounds come exclusively from the agent catalogue, `contracts/interface/generated/cli-contract.json`, and `contracts/limits.toml`.
- **Upgrade and rollback impact:** Existing service enum values, frame schemas, and `IPC_WIRE_VERSION` remain unchanged. Older daemons reject `SensorIngest` during handshake; uninstall and restart clean up owned sockets only after verifying `(dev, ino)` match.

## 4. Security, Privacy, and Tenancy Review

- All listeners remain local-only (Unix domain socket or Windows named pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`).
- Observation payloads enter `P8` capture-level redaction before receipt signing and recorder persistence; caller session scoping hashes the OS principal so raw UIDs/SIDs are not written into session IDs.
- Changes touch `crates/grdr-wire`, `crates/grdr-peer-os`, and `programs/grdr-daemon` (trust-core paths under `security/trust-core.paths`) and fail closed (`P13`) when lineage, kernel peer state, or contract limits cannot be verified.

## 5. Verification Plan

- Unit and integration tests in `grdr-wire`, `grdr-peer-os`, and `grdr-daemon` covering endpoint resolution, `Protected` override refusal, pre-`Ready` lineage and service-mismatch refusals, credit gating, rate limiting, observation validation, `Once`-grant non-consumption, and signed Receipt verification.
- Cross-platform install-smoke and QA scripts pass isolated `--sensor-ingest-endpoint` paths to preserve zero-residue uninstall checks.
- Repository gates: `cargo fmt --all -- --check`, `cargo clippy --workspace --locked --all-targets -- -D warnings`, `cargo test -p grdr-wire -p grdr-peer-os -p grdr-daemon --locked`, `node scripts/check-architecture.mjs`, and `node scripts/check-docs.mjs`.
