<!-- SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0 -->

# grdr-kit

In-process Rust telemetry runtime that detects AI coding agents on the host and delivers typed `grdr.kit.v1alpha1` events to security, EDR, XDR, and SIEM products.

`grdr-kit` is observe-only: it makes no policy decisions, emits no verdicts or findings, installs no hooks, writes nothing to local agent configurations, and makes no outbound network connections.

## Quick start

```rust
use grdr_kit::{Kit, KitConfig};

let config = KitConfig::new(pseudonym_key_bytes, digest_key_bytes);
let kit = Kit::start(config)?;
let rx = kit.subscribe()?;

// `recv` blocks until the next event and returns `Ok(None)` only after the kit stops.
while let Ok(Some(event)) = rx.recv() {
    // Process AgentDetected, AgentRemoved, or KitHealth events.
    let _ = event;
}

kit.stop()?;
```

## Core capabilities

- **Read-only agent discovery:** Periodically scans agent installations, configurations, and hook presence from catalogue definitions and vendor-supplied declarations, reporting every present agent on initial startup and emitting `AgentDetected` and `AgentRemoved` events as host state changes. A repeated `AgentDetected` with a known `agent_instance_id` updates that instance; when an agent's program identity changes, the old instance gets `AgentRemoved` before the new one is announced. Each subscriber stream carries a monotonic `seq` assigned on enqueue, so a `KitHealth` drop range names the exact gap in that stream.
- **Vendor-declared custom agents:** Accepts Ed25519-signed host agent declarations (`SignedAgentDeclaration`) in `KitConfig` so proprietary or in-house agents emit discovery events without code changes; declarations are accepted only when signed by a key listed in `trusted_declaration_keys`; tampered, unsigned or unpinned declarations fail closed on startup.
- **Privacy defaults enabled:** Passes every event through the Guardrails capture filter before queueing. At the default `metadata` capture level, device, user, and path identifiers are HMAC-SHA256 pseudonymised under your supplied keys, and raw paths or content fields are withheld with redaction metadata populated.
- **Bounded subscriber delivery:** Each subscriber receives a fixed-capacity queue sized from operational limits. Slow readers drop oldest undelivered events rather than stalling collection or growing memory without bound, and receive one `KitHealth` gap record, delivered ahead of the next event they read, reporting the source, dropped count, sequence range, and time window. Drops that happen before the subscriber reads are merged into that one record.
- **Explicit lifecycle:** Tracks runtime state explicitly as `Stopped`, `Running`, and `Stopping`, returning structured `GRDR-KIT-*` errors for invalid state transitions or configuration errors.

## Verification

```sh
cargo test --locked -p grdr-kit
cargo clippy --locked -p grdr-kit --all-targets -- -D warnings
cargo deny --manifest-path crates/grdr-kit/Cargo.toml --all-features --config security/deny.embedded.toml check
```
