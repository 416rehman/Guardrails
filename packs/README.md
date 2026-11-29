# packs

Content that tells Guardrails what to look for and what to do about it. A pack is a folder of data (Cedar policy files, YAML lists, detection rules) with a `pack.toml` that names the pack and lists every field of an action it reads. Packs are data, not code: you change what Guardrails enforces by changing or adding a pack.

## Who uses it

Security teams who want to read or change the rules, and contributors who add detections or support for a new agent.

## What is here

| Folder | What it holds |
| --- | --- |
| [`essentials`](essentials/) | The default rules every install gets: protect control files, credential stores and elevation |
| [`rules`](rules/) | The annotated copy of the Essentials rules that the engine loads with Modes and messages |
| [`base`](base/) | The baseline permit rules and the frozen-session rule |
| [`agents`](agents/) | Protect the hook and Guardrails control files, limit nested sub-agents |
| [`secrets`](secrets/) | Credential stores, inline secrets and decoy credentials |
| [`credential-locator`](credential-locator/) | Where credentials live on a machine, and rules for touching them |
| [`destructive`](destructive/) | Recursive deletes and disk-wiping commands |
| [`egress`](egress/) | Cloud metadata endpoints, uploads and unusual ports |
| [`dataflow`](dataflow/) | Sending data out after reading secrets or untrusted web content |
| [`elevate`](elevate/) | `sudo`, `doas`, `runas` and other privilege elevation |
| [`supply-chain`](supply-chain/) | Pipe-to-shell installs and package publishing |
| [`mcp`](mcp/) | Unpinned Model Context Protocol (MCP) servers and tools |
| [`cloud`](cloud/) | Cloud administration commands |
| [`detections`](detections/) | 46 detection rules in a Sigma-style format, and the response actions |
| [`l0`](l0/) | Detections compiled for other security tools (KQL, SPL, EQL, XQL, LogScale) |
| [`catalogue`](catalogue/) | The list of known agents, hook formats and model endpoints |
| [`building-blocks`](building-blocks/) | Agent SDKs and frameworks to spot in a workspace |
| [`compliance`](compliance/) | Frameworks, controls and evidence queries for audits |
| [`lists`](lists/) | Shared lists: protected paths, signal patterns, network endpoints and more |
| [`intel`](intel/) | A sample threat-intelligence pack |
| [`trust-roots.toml`](trust-roots.toml) | The public key of the signer whose packs Guardrails trusts |

## Modes

A rule never uses a stronger Mode than its `@max_mode` annotation allows. In the rule folders above, each `forbid` rule is either `Ask` (needs a person's approval) or `Block` (denied). `Watch` records without interfering and `Off` disables a rule; an operator or the policy screen chooses them per rule.

## Use it

Check the packs against their tests and manifests:

```sh
cargo test -p grdr-conformance --locked
cargo test -p grdr-core --locked
```

Add a rule or pack: [Adding a rule or pack](../docs/extending/adding-a-rule-or-pack.md). Add an agent: [Adding an agent manifest](../docs/extending/adding-an-agent-manifest.md).

## Status

Only the Essentials, compliance and detections packs carry a `signature.json` in this repository, and the engine builds Essentials in as its default. The other policy folders hold the rules and tests; the engine's own tests load them, and several of their lists are built into the engine.
