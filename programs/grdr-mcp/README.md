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
- Tells the daemon which server each call is for, how it is reached (stdio or HTTP) and whether the server and the tool are approved, so the policy in [`packs/mcp`](../../packs/mcp/) can allow only approved servers and tools.
- When that policy denies tools that are not approved, leaves them out of the `tools/list` answer. It asks the daemon once per list, about the first tool that is not approved, and leaves the list whole if the daemon does not answer.
- Asks the daemon for a decision on every call. If the daemon cannot be reached within `--timeout-ms` it falls back to the signed floor file, and otherwise refuses.
- Blocks requests to private network addresses (so a tool cannot be tricked into calling internal services) and filters server-sent events.
- Starts stdio servers with secrets stripped from their environment and under OS containment from [`grdr-sandbox-engine`](../../crates/grdr-sandbox-engine/): on Linux no privilege gain, no capabilities and the system-call profile its command line selects (`packs/lists/sandbox-worker-profiles.yaml`), on macOS a Seatbelt profile that keeps credential stores and agent control files out of reach, on Windows a job object the server joins before it runs and that ends it with the broker.

For a simpler wrapper without the HTTP mode, `grdr mcp-proxy` in [`grdr`](../grdr/) wraps a stdio server.

## Related

- [`grdr-mcp-relay`](../../crates/grdr-mcp-relay/): the shared stdio and Streamable HTTP/SSE relay this broker hooks into.
- [`grdr-mcp-proto`](../../crates/grdr-mcp-proto/): the parsing and pinning logic.
- [`grdr-broker`](../../crates/grdr-broker/): the shared broker engine.
- [`packs/mcp`](../../packs/mcp/): the MCP policy rules.
