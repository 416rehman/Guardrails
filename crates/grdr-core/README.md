# grdr-core

The decision engine. It takes one thing an agent wants to do and answers with a Verdict.

## Who uses it

The evaluation engine program (`grdr-engine`), the `grdr` command line (offline `check`), the server's policy tester, the proxy and Model Context Protocol (MCP) broker, and anyone embedding Guardrails decisions in their own tool.

## What it does

- **Policy** (`policy`): loads Cedar policy packs, applies Grants and the kill switch, and returns a Verdict and Receipt data. It ships the Essentials pack. `Engine` keeps per-session state between calls.
- **Analyse** (`analyze`): turns raw input into facts a rule can use. It parses POSIX shell, PowerShell and cmd command lines, classifies paths and network targets, scans content for secrets and decodes nested encodings within fixed budgets.
- **Detect** (`detect`): runs detection rules written in a Sigma-like YAML form, checks pack signatures and handles the kill switch.
- **Session** (`session`): tracks what happened earlier in a session (for example a secret was read, then data left) and applies session rules. The lineage graph and the session registry keep a bounded number of recent records in memory (`endpoint.session` in `contracts/limits.toml`) and move the oldest edges and ended sessions to a local store you attach (`ColdStore`, implemented by `grdr-store-local`), so a long or multi-agent run is never refused for size. A resumed session gets its labels back from the store. With no store attached (`RefuseSpill`) a full cache fails with `GRDR-SESS-0005` and drops nothing. The policy `Engine` never evicts a session that carries a label or is frozen: clean sessions go first, least recently used first.
- **Audit** (`audit`): hash commitments and hash trees (Merkle trees, which let you prove one record belongs to a log without showing the rest) for the tamper-evident log.
- **Compile** (`compile`): builds the small floor table that [`grdr-fastpath`](../grdr-fastpath/) checks when the engine is unreachable.

## Use it

```toml
grdr-core = { workspace = true }
```

```sh
cargo test -p grdr-core --locked
```

From the command line, `grdr check --action file.write --target .claude/settings.json` runs this engine offline (see [`programs/grdr`](../../programs/grdr/)).

## Status

Used today by the engine program, the CLI, the server, the proxy and the MCP broker. The packs it loads are in [`packs/`](../../packs/). The crate makes no network calls.

## Related

- [`grdr-discover`](../grdr-discover/): agent identity, behavioural discovery and the YAML parser.
- [`grdr-model`](../grdr-model/): the types it reads and returns.
- [`grdr-policy-ref`](../grdr-policy-ref/): an independent second implementation used to cross-check it.
