# grdr-broker

Lets other tools add their own opinion to a Guardrails decision, and mediates Model Context Protocol (MCP) and model calls, without any of them being able to loosen a block.

## Who uses it

The MCP broker (`grdr-mcp`) and the conformance suite. Vendors and teams who want to plug in their own checker write a provider manifest for it.

## What it does

- **Hook broker** (`HookBrokerEngine`): sends a request to every configured provider in parallel under a deadline and merges the answers most-restrictive-first (`Deny` beats `StepUp`, which beats `Defer`, `Modify` and `Allow`). A provider can tighten a decision but never loosen one. The default deadline is 150 ms and the maximum is 1000 ms.
- **Provider manifests** (`ProviderManifest`, `load_providers_dir`, `validate_provider_set`): declare a provider's kind, what it may see, what to do if it fails (`on_failure`) and whether it is model-backed. Every manifest file in `providers.d/` must carry a companion `<manifest>.sig` DSSE/Ed25519 envelope signed by a trusted key with `KeyPurpose::ConnectorPlugin` (`GRDR-BRK-0008`), and IPC endpoints accept only peer-authenticated `unix:///`, `\\.\pipe\`, or loopback `mtls://` addresses.
- **IPC provider transport** (`PeerAuthenticatedTransport`, `IpcVerdictProvider`): frames bounded JSON `ProviderEvalRequest` / `ProviderVerdictResponse` calls over a caller-supplied peer-authenticated transport.
- **Command hooks**: runs and judges the command-style hooks of other agents, and lists foreign hooks.
- **MCP and LLM brokers** (`McpBroker`, `LlmBroker`, behind the default `core-brokers` feature): decide on MCP tool calls and model requests. Disable default features (`default-features = false`) when linking only the hook broker into `grdr-daemon` without `grdr-core`.
- A circuit breaker that stops calling a failing provider, a worker pool, and secret-pattern rules.
- A capability matrix (`build_capabilities_json`) describing what each agent's hook can and cannot enforce.

## Use it

```sh
cargo test -p grdr-broker --locked
```

## Related

- [`spec/hook-broker`](../../spec/hook-broker/): the provider protocol in full.
- [`grdr-mcp`](../../programs/grdr-mcp/): the program that runs the MCP broker.
- [`grdr-hook`](../../programs/grdr-hook/): the thin program that hands requests to a provider.
