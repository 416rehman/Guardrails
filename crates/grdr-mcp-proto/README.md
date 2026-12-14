# grdr-mcp-proto

Reads Model Context Protocol (MCP) messages and checks that an MCP server's tools have not changed or been tampered with.

## Who uses it

The MCP relay (`grdr-mcp-relay`), the MCP broker (`grdr-mcp`), the network proxy (`grdr-proxy`), the hook broker and the conformance suite.

## What it does

- Strict JSON-RPC 2.0 parsing for MCP, parameterized by the `[endpoint.mcp]` depth and frame size limits from `contracts/limits.toml` (`parse_mcp_request`, `parse_strict_mcp_json`).
- Turns a tool call into an action attempt that the engine can judge (`mcp_call_to_attempt`).
- **Tool pinning**: fingerprints each tool's description and schema and flags a change (`canonical_tool_digest`, `verify_tool_pin`).
- **Tool poisoning checks**: looks in tool metadata for hidden control characters, instructions that override the prompt, instructions to send data out and hidden XML tags (`detect_tool_poisoning`).
- Builds an OAuth step-up response when a tool needs stronger approval.
- Helpers for read-only "progressive" tools.

## Use it

```sh
cargo test -p grdr-mcp-proto --locked
```

## Related

- [`grdr-mcp-relay`](../grdr-mcp-relay/), [`grdr-mcp`](../../programs/grdr-mcp/) and [`grdr-proxy`](../../programs/grdr-proxy/): the callers.
- [`packs/mcp`](../../packs/mcp/): the policy rules for MCP servers and tools.
