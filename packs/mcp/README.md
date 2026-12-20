# mcp

Rules for Model Context Protocol (MCP) servers and tools: what is pinned is trusted, what is not needs approval.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/mcp.cedar`: the rules below.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `mcp.server-allow-list` | Block (ships in Watch) | Connecting to, or calling a tool on, an MCP server that is not approved |
| `mcp.tool-pin` | Block (ships in Watch) | Calling a tool that is not in the approved manifest |
| `mcp.unpinned-server` | Ask | Connecting to an MCP server with no pinned identity |
| `mcp.unpinned-write-tool` | Ask | Calling an unpinned tool that can write |
| `mcp.unextracted-args` | Ask | A state-changing call whose arguments could not be read |

## Allow only approved servers and tools

The broker marks each call with the server it is for and whether the server and the tool are approved. The two rules above ship in Watch: they record what they would stop and stop nothing. To turn the allow-list on, raise `mcp.server-allow-list` to Ask or Block in your organisation's policy layer; raise `mcp.tool-pin` the same way to hold tools to the approved manifest. At Block, the broker also leaves unapproved tools out of the tool list the agent sees.

Every attribute a rule reads must be listed under `[[reads]]` in `pack.toml`, or the pack does not load.

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`grdr-mcp`](../../programs/grdr-mcp/): the broker that pins servers and tools.
- [`grdr-mcp-proto`](../../crates/grdr-mcp-proto/): the pinning code.
