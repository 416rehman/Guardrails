# crates

The Rust libraries of Guardrails. The programs you run are in [`programs/`](../programs/). Every crate here is a member of the root Cargo workspace.

The 18 crates marked `publish = true` in [`contracts/surfaces.toml`](../contracts/surfaces.toml) name their README in `Cargo.toml` (`readme = "README.md"`). `grdr-messages` and the other crates marked `publish = false` do not, because they are not published.

Run any crate's tests with `cargo test -p <crate> --locked`. The crate map and the dependency rules are in [`docs/crates`](../docs/crates/README.md).

## Foundation

| Crate | What it is |
| --- | --- |
| [`grdr-proto`](grdr-proto/) | Rust types for every network message |
| [`grdr-schema`](grdr-schema/) | The Cedar schema, limits, brand and error code names, embedded |
| [`grdr-crypto`](grdr-crypto/) | The one place that does hashing, signing and encryption |
| [`grdr-model`](grdr-model/) | The shared data types: Mode, Verdict, action attempts and Receipts |
| [`grdr-compat`](grdr-compat/) | Version compatibility and upgrade-path rules |
| [`grdr-ports`](grdr-ports/) | The traits that storage, bus and sensor back ends implement |
| [`grdr-wire`](grdr-wire/) | The message format between local programs |
| [`grdr-strings`](grdr-strings/), [`grdr-messages`](grdr-messages/) | Translated text, and the messages built from it |

## Decisions

| Crate | What it is |
| --- | --- |
| [`grdr-core`](grdr-core/) | The decision engine |
| [`grdr-fastpath`](grdr-fastpath/) | The small offline checker |
| [`grdr-policy-ref`](grdr-policy-ref/) | A second implementation used to cross-check the engine |
| [`grdr-intel`](grdr-intel/) | Threat-intelligence feeds and offline lookup |
| [`grdr-review`](grdr-review/) | Model-assisted review helpers |
| [`grdr-llm-proto`](grdr-llm-proto/), [`grdr-mcp-proto`](grdr-mcp-proto/) | Readers for model-provider and Model Context Protocol (MCP) traffic |
| [`grdr-broker`](grdr-broker/) | Third-party verdict providers and the MCP and model brokers |

## Discovery, identity and endpoint

| Crate | What it is |
| --- | --- |
| [`grdr-discover`](grdr-discover/) | Identifies AI agents, scores behavioural loops and parses YAML manifests |
| [`grdr-session-join`](grdr-session-join/) | Correlates sessions, process keys, hooks, lineage depth, and outward pseudonyms without policy rules |
| [`grdr-agents`](grdr-agents/) | Finds agents and installs hooks |
| [`grdr-identity`](grdr-identity/) | Agent identity, brokered credentials and secret storage |
| [`grdr-sandbox-engine`](grdr-sandbox-engine/) | Runs commands with containment |
| [`grdr-sensor-linux`](grdr-sensor-linux/), [`grdr-sensor-macos`](grdr-sensor-macos/), [`grdr-sensor-windows`](grdr-sensor-windows/) | Per-system sensors |
| [`grdr-ipc-os`](grdr-ipc-os/), [`grdr-peer-os`](grdr-peer-os/), [`grdr-os-service`](grdr-os-service/), [`grdr-os-clock`](grdr-os-clock/), [`grdr-os-keystore`](grdr-os-keystore/) | Local connections, caller identity, service control, time and hardware-held keys |
| [`grdr-store-local`](grdr-store-local/) | The on-device spool, recorder and audit checkpoints |
| [`grdr-update`](grdr-update/) | Trust rules for updates |

## Server

| Crate | What it is |
| --- | --- |
| [`grdr-rel-sqlite`](grdr-rel-sqlite/), [`grdr-rel-postgres`](grdr-rel-postgres/) | Relational store on SQLite and PostgreSQL |
| [`grdr-bus-log`](grdr-bus-log/), [`grdr-bus-nats`](grdr-bus-nats/) | Message bus on SQLite and on NATS JetStream (a message-queue system) |
| [`grdr-blob`](grdr-blob/), [`grdr-lake`](grdr-lake/), [`grdr-jobs`](grdr-jobs/) | Object storage, the event lake and durable jobs |
| [`grdr-export`](grdr-export/), [`grdr-integrations`](grdr-integrations/) | Sending data to SIEMs (security log platforms) and other products |
| [`grdr-comply`](grdr-comply/) | Compliance evidence and privacy documents |
| [`grdr-saas`](grdr-saas/) | Building blocks for a hosted, multi-cell service |
| [`grdr-ui-model`](grdr-ui-model/) | The data behind the desktop and tray screens |

## Tools for contributors

| Crate | What it is |
| --- | --- |
| [`grdr-ports-testkit`](grdr-ports-testkit/) | In-memory back ends and shared tests for adapters |
| [`grdr-conformance`](grdr-conformance/) | Cross-crate behaviour checks |
| [`grdr-bench`](grdr-bench/) | Capacity benchmarks of the server: lake, bus and one cell |
| [`grdr-schema-lint`](grdr-schema-lint/) | Checks the contract files |
| [`grdr-interface-gen`](grdr-interface-gen/) | Generates text, token and route code from the interface files |
