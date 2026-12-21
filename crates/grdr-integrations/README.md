# grdr-integrations

The connectors between Guardrails and other products: notifications, email, governance tools and plugin components.

## Who uses it

The server. Developers extending Guardrails with a new connector use its SDK helpers.

## What it does

- **Notifications and email**: Slack, Mattermost, Teams, PagerDuty, Alertmanager and signed-webhook channels with quiet hours and button policies, plus SMTP email over TLS with right-to-left aware templates (`notifications`, `mailer`).
- **Outbox**: delivery with a circuit breaker per destination, probing, and retry limits.
- **Suppression list**: the addresses an organisation's email has bounced or drawn complaints from (`SuppressionList`). The mailer checks the list before it sends and the server keeps one list per organisation.
- **Governance tools**: builds evidence pushes for GRC (governance, risk and compliance) products (`GrcTarget`, `build_grc_evidence_push`).
- **Enrichment**: adds asset and threat context to a finding (`enrich_finding_context`).
- **Importers**: reads existing settings from Claude Code, Codex and Copilot and OpenShell, and Numbat NDJSON, and reports how exactly each item maps.
- **Rule compilation**: turns portable detections into queries for other tools (`compile_down_to_target`).
- **SaaS and registry pollers**: parses Anthropic activity pages and Model Context Protocol (MCP) registry pages.
- **Cloud agent callouts**: parses Anthropic hook and Copilot Studio requests and returns a decision.
- **Plugins**: signed WebAssembly connector components with fixed computation, elapsed time and memory limits and approved host grants, a shared `IntegrationAdapter` contract, and a supervised out-of-process gRPC plugin host (`grdr.plugin.v1alpha1.PluginService`) with binary digest/signature checks, peer-verified local IPC (Unix domain socket or Windows named pipe requiring explicit `O:{user_sid}` SDDL ownership), and short-lived credential exchange (`OAuth2`/`Entra`, AWS `STS`, Kafka `OAUTHBEARER`).

To activate a WebAssembly connector, approve its manifest and configure a trusted public key with the
`connector-plugin` purpose. The signature covers the manifest and the SHA-256 digest of the
exact component file. Connector publishers can use `WasmComponentSignature::sign` to sign
the manifest. The integration host calls `WasmComponentRuntime::load` and passes credentials
and outbound delivery policy scoped to the instance.

The [connector interface](wit/README.md) describes the available entry points and host functions.
WebAssembly plugins get a fresh sandbox for each invocation and can keep instance state through the
state grant. An update that adds a grant, destination scope, or secret reference pauses the instance
until an operator approves it. Invocation failures report when the instance reaches its
configured threshold for a coverage gap. The sandbox limits live in `contracts/limits.toml`.
- **SDK helpers**: scaffolds a new connector, records HTTP cassettes with secrets scrubbed, checks vendor sunset dates and runs fault-injection suites.
- Notifications, pollers and mail sent through the shared outbound transport in [`grdr-egress`](../grdr-egress/).

## Use it

Signed webhook notifications can be verified using the same Standard Webhooks headers as exports. The [delivery destination guide](../../docs/extending/adding-an-integration-destination.md) covers choosing a key and rotating it.

```sh
cargo test -p grdr-integrations --locked
```

## Limits

A connector needs your own account with the vendor (Slack, a GRC tool, an SMTP server). Delivery to the real services is not exercised by this crate's tests.

## Related

- [`grdr-export`](../grdr-export/): SIEM (security log platform) and log sinks.
- [`grdr-server`](../../programs/grdr-server/): the caller.
- [Extending Guardrails](../../docs/extending/).
