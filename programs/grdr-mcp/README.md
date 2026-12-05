# grdr-mcp

A security broker that sits between an agent and an Model Context Protocol (MCP) server. It judges each tool call before the server sees it.

## Who uses it

Developers and IT staff who want to control which MCP tools an agent can use.

## Use it

Wrap a local (stdio) MCP server:

```sh
cargo run -p grdr-mcp -- --server-name files --agent-name claude-code stdio -- npx some-mcp-server
```

Or serve a loopback HTTP endpoint that forwards to a remote MCP server:

```sh
cargo run -p grdr-mcp -- --server-name files http --port 18090 --upstream-url https://mcp.example.com/mcp
```

Options: `--daemon-endpoint`, `--local-endpoint`, `--protected`, `--timeout-ms`, `--session-id`, `--progressive-tools` (expose read-only inspection tools). `--allow-loopback-upstream` lets the HTTP mode forward to a loopback server and works only outside the Protected profile.

## What it does

- Fingerprints each tool (name, description, schema) and refuses a call when the tool has changed since it was pinned.
- Rejects tools whose descriptions contain hidden or manipulative text, and tools that shadow another tool's name.
- Asks the daemon for a decision on every call. If the daemon cannot be reached within `--timeout-ms` it falls back to the signed floor file, and otherwise refuses.
- Blocks requests to private network addresses (so a tool cannot be tricked into calling internal services) and filters server-sent events.
- Starts stdio servers with secrets stripped from their environment and under OS containment from [`grdr-sandbox-engine`](../../crates/grdr-sandbox-engine/): on Linux no privilege gain and the default system-call deny-list, on Windows a job object that ends the server with the broker.

For a simpler wrapper without the HTTP mode, `grdr mcp-proxy` in [`grdr`](../grdr/) wraps a stdio server.

## Related

- [`grdr-mcp-proto`](../../crates/grdr-mcp-proto/): the parsing and pinning logic.
- [`grdr-broker`](../../crates/grdr-broker/): the shared broker engine.
- [`packs/mcp`](../../packs/mcp/): the MCP policy rules.
