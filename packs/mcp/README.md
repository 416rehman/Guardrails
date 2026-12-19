# mcp

Rules for Model Context Protocol (MCP) servers and tools: what is pinned is trusted, what is not needs approval.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/mcp.cedar`: the rules below.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `mcp.unpinned-server` | Ask | Connecting to an MCP server with no pinned identity |
| `mcp.unpinned-write-tool` | Ask | Calling an unpinned tool that can write |
| `mcp.unextracted-args` | Ask | A state-changing call whose arguments could not be read |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`grdr-mcp`](../../programs/grdr-mcp/): the broker that pins servers and tools.
- [`grdr-mcp-proto`](../../crates/grdr-mcp-proto/): the pinning code.
