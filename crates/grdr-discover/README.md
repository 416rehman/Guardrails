# grdr-discover

Identifies AI coding agents and parses YAML catalogues and manifests without pulling in the policy decision engine.

## Who uses it

[`grdr-agents`](../grdr-agents/) (local discovery, catalogues and hooks), [`grdr-core`](../grdr-core/) (detection and session rule loading), [`grdr-broker`](../grdr-broker/), [`grdr-comply`](../grdr-comply/), [`grdr-export`](../grdr-export/), [`grdr-integrations`](../grdr-integrations/), [`grdr-server`](../../programs/grdr-server/) and telemetry tools that scan endpoints without policy evaluation.

## What it does

- **Agent identity (`discover::identity`)**: normalises program identities across code signatures, package ecosystems, container image digests, source trees and executable paths, and computes per-tenant scoped identifiers.
- **Behavioral discovery (`discover::behavior`)**: scores multi-turn LLM and tool-effect cadence, records visibility tiers and could-not-look reasons, and summarises fleet coverage (`summarize_coverage`).
- **YAML subset parser (`yaml`)**: pure-Rust bounded YAML 1.2 subset parser (`parse_yaml`, `YamlValue`, `YamlError`) that rejects duplicate keys, tabs, multi-document markers and excessive depth or node counts.

## Use it

```toml
grdr-discover = { workspace = true }
```

```sh
cargo test -p grdr-discover --locked
```

## Status

Pure, sans-IO library crate: it performs no filesystem, clock or network calls.

## Related

- [`grdr-agents`](../grdr-agents/): probes homes, reads agent catalogues and installs hooks.
- [`grdr-core`](../grdr-core/): the policy and detection engine built above this crate.
- [`grdr-model`](../grdr-model/): the shared domain types and error records it uses.
