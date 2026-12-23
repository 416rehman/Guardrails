# grdr-kit

layer: 3   privilege: none   renders: none
surface: public   squad: ecosystem   trust core: yes (P8 filter, signed declaration verification, [kit] closure)
stability: experimental (contracts/surfaces.toml)
design: docs/design/26-embedding-oem-and-white-label.md section 2; docs/design/03-system-architecture-and-modularity.md; docs/design/04-event-model-and-schemas.md; docs/spec/telemetry-kit/README.md

## Purpose
Output-only Agent Telemetry Kit runtime (`grdr-kit`). Collects local AI-agent presence and lifecycle signals in observe-only mode, applies the P8 capture filter (`metadata` default), enforces bounded per-subscriber delivery with `KitHealth` overflow gap events, and emits typed `grdr.kit.v1alpha1` events. Evaluates no policy, computes no verdicts or findings, performs no blocking, and carries no network uplinks or local stores.

## Invariants
- Closure rule (`contracts/architecture.toml [kit]`): never depend directly or transitively (normal or build deps, workspace or external) on `cedar-policy`, `cedar-policy-core`, `grdr-daemon`, `grdr-server`, `grdr-uplink`, `grdr-store-local`, `grdr-rel-*`, `grdr-lake`, `grdr-bus-*`, `grdr-saas`, `grdr-jobs`, `grdr-integrations`, `grdr-broker`, `grdr-sandbox-engine`, `grdr-core`, `grdr-agents`, `grdr-peer-os`, `grdr-os-clock`, `grdr-os-service`, `grdr-ipc-os`, `grdr-export`, or `grdr-update`.
- Deferred to `kit-c-abi` (`docs/design/26`): `grdr-kit` still links `aws-lc-rs`/`aws-lc-sys` transitively through `grdr-crypto` (7 core crypto modules use `aws-lc-rs` directly); removing it requires splitting a pure-Rust digest/HMAC/Ed25519 subset in `grdr-crypto` separately rather than patching inside `grdr-kit`.
- Layer discipline (`ARCH-001`, `ARCH-002`): depend only on Layer 0-2 crates (`grdr-kit-schema`, `grdr-schema`, `grdr-model`, `grdr-discover`, `grdr-crypto`, `grdr-ports`); zero dependencies on sibling Layer 3 crates (`grdr-agents`, `grdr-os-clock`, `grdr-peer-os`, etc.).
- Explicit lifecycle enum (`Stopped`, `Running`, `Stopping`), zero boolean lifecycle flags (`S4`).
- A subscriber queue coalesces its drops into one pending `KitHealth` gap that is delivered ahead of the next queued event, so a drop range always names the real gap in that stream and no gap-report cadence key exists.
- Every event enters subscriber queues only after passing `grdr_model::capture_filter::apply_capture` (`metadata` default).
- All capacities, subscriber limits, polling intervals and key lengths come from `contracts/limits.toml [kit]` via `grdr_schema::limits::load_embedded_limits()`.
- No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`, unchecked indexing, or `unsafe` in non-test code; checked or saturating arithmetic only.
- All error codes are registered in `contracts/codes/registry.toml` under `GRDR-KIT-<NNNN>`.

## How to test
- `cargo test --locked -p grdr-kit`
- `cargo clippy --locked -p grdr-kit --all-targets -- -D warnings`
- `cargo deny --manifest-path crates/grdr-kit/Cargo.toml --all-features --config security/deny.embedded.toml check`
- `node scripts/check-architecture.mjs`
- `node scripts/check-architecture.mjs --self-test`

## Data classes
Reads local paths strictly read-only via `LocalFsPort` to observe agent presence and hook state. Pseudonymises device, user, and path identifiers using vendor keys (`min_key_bytes` enforced at start) and withholds `content.argument` / `content.body` at default `metadata` capture level. Logs and error strings are `LogSafe` only.

## Do not
- Add `grdr-core`, `grdr-agents`, `cedar-policy` policy evaluation, verdict types, or write/hook-install actions.
- Hardcode per-agent branches or numerical limits in Rust source.
