# grdr-mcp-relay

Decision-free Model Context Protocol (MCP) transport relay for stdio child processes and Streamable HTTP/SSE servers, with pass-through call observation.

## Who uses it

- Partner and telemetry integrations using `McpCallObserver` to record MCP server identity, invoked tools, descriptor digests, and call latency without loading policy or evaluation code.
- The Guardrails MCP broker ([`grdr-mcp`](../../programs/grdr-mcp/)) implementing `McpRelayHook` to apply policy decisions, descriptor pinning, protocol revision checks, and OAuth step-up enforcement on the same transport.

## What the relay sees

When `McpCallObserver` is attached, each observed call emits an `McpObservedCall` carrying:

- `server`: the configured `server_id` paired with the upstream URL (`McpTransportIdentity::Http`) or domain-separated SHA-256 digest of the wrapped child command arguments (`McpTransportIdentity::Stdio`, computed by `stdio_argv_digest`).
- `parse_status`: whether the frame decoded as strict JSON-RPC 2.0 MCP (`Parsed`) or failed JSON/RPC validation (`Unparsed`).
- `method`: decoded `McpMethod` when parsed (`initialize`, `tools/list`, `tools/call`, `resources/read`, `prompts/get`, `sampling/createMessage`, `elicitation/create`, `roots/list`, or `Custom`).
- `tool_name` and `tool_digest`: for tool invocations, the target tool name and its `canonical_tool_digest` recorded from earlier `tools/list` replies for the same `server_id`.
- `jsonrpc_id`: correlation id when present on the request.
- `request_at`, `response_at`, and `duration`: wall-clock timestamps for the request and matching response and elapsed call latency.

`McpObservedCall` never stores tool arguments or result text.

## What the relay never changes

- Under `McpCallObserver`, `on_client_request` always returns `ClientRequestOutcome::Forward` and `on_server_response` always returns `ServerResponseOutcome::Forward`.
- Request and response payloads on stdio, HTTP bodies, and SSE frames are written verbatim byte-for-byte (whitespace, formatting, SSE comments, and `[DONE]` markers preserved).
- Malformed JSON lines or HTTP request payloads are forwarded unchanged and reported as `McpCallParseStatus::Unparsed`, never dropped or rewritten.
- No pin state, approval state, policy packs, or broker credentials live in this crate.

## Limits enforced

All transport bounds come from `[endpoint.mcp]` in [`contracts/limits.toml`](../../contracts/limits.toml) via `grdr_schema::limits::EndpointMcpLimits`:

- `stdio_line_max_bytes`: maximum line length accepted on stdio client and child streams.
- `http_body_max_bytes`: maximum request and non-SSE response payload size on HTTP relays.
- `max_frame_bytes` and `json_max_depth`: maximum JSON-RPC frame size and container nesting depth passed to [`grdr-mcp-proto`](../grdr-mcp-proto/).
- `tracked_tools_per_server`: bounded per-server descriptor digest and in-flight correlation capacity.
- `sse_event_max_bytes`, `sse_stream_max_bytes`, and `sse_chunk_idle_timeout_s`: per-event, total-stream, and idle read limits on upstream SSE streams.
- `http_request_timeout_s`: timeout applied to vetted pinned HTTP requests.
- `diagnostic_max_chars`: maximum characters retained in sanitized relay diagnostics.

HTTP upstream connections resolve DNS first via `resolve_and_vet_upstream`, block loopback (outside `SsrfPolicy::AllowLoopbackTestOnly`), RFC 1918, carrier-grade NAT, link-local, metadata endpoints, and IPv6 special-use ranges, disable redirects and ambient proxies, verify the connected socket address against the vetted IP, and require identity `Content-Encoding`.

## Verify

```sh
cargo test -p grdr-mcp-relay --locked
```

## Related

- [`grdr-mcp-proto`](../grdr-mcp-proto/): strict JSON-RPC parsing and `canonical_tool_digest`.
- [`grdr-mcp`](../../programs/grdr-mcp/): deciding MCP broker implemented over `McpRelayHook`.
