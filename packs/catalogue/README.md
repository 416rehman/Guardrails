# catalogue

The list of AI agents Guardrails knows about, written as data. Discovery, hook installation and the hook program read it, so support for an agent is a file here and not a code change.

## What it contains

- `agents/<name>.yaml`: one file per agent. Each gives the name, vendor, the surfaces it runs on (CLI, IDE extension and so on), the action classes it can declare, how Guardrails controls it (`hook-shim`, `mcp-broker` or `provider-proxy`) and where to find it (program names, npm and PyPI packages, VS Code extensions, settings folders). 17 agents are described: Aider, Amazon Q, Antigravity, Claude Code, Cline, Codex, Continue, Cursor, Gemini CLI, GitHub Copilot, Junie, Kiro, OpenCode, Pi, Roo Code, Windsurf and Zed AI.
- `catalogue.yaml`: all of the agent entries in one file. The build embeds this one, and a test fails if it drifts from `agents/`.
- `hook-dialects.yaml`: how to read each agent's hook event and how to answer it, including `fields`, the payload keys that name each fact (a key may name only one).
- `model-endpoints.yaml`: the environment variables that set an agent's model base URL, and the prefix of decoy credentials.
- `attribution-hops.yaml`: helper programs (container runtimes and similar) that sit between an agent and what it runs, used to keep an action attributed to the right agent.

## Use it

```sh
cargo run -p grdr -- scan
cargo test -p grdr-agents --locked
```

To add an agent, follow [Adding an agent manifest](../../docs/extending/adding-an-agent-manifest.md).

## Related

- [`grdr-agents`](../../crates/grdr-agents/): reads the catalogue.
- [`grdr-hook`](../../programs/grdr-hook/): reads the hook dialects.
