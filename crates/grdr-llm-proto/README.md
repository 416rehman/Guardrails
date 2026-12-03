# grdr-llm-proto

Reads the traffic between an agent and a model provider (and between agents) so Guardrails can see what is being sent, without running the model.

## Who uses it

The network proxy and the tool broker.

## What it does

- Inspects model requests over HTTP (`inspect_llm_http_request`) and follows streamed answers as they arrive (an incremental server-sent-events decoder and a delta inspector for tool calls).
- Parses realtime WebSocket frames, AWS event-stream frames (Bedrock) and gRPC frames.
- Parses agent-to-agent (A2A) requests and agent cards, over JSON and gRPC.
- Decompresses request and response bodies with strict size limits and refuses nested or oversize encodings.
- Reads the signature headers of AWS-signed requests to identify the signer (`sigv4`) and parses JWS signature envelopes.
- Keeps a registry of decoy values and spots them in outgoing traffic (`decoy_registry`, `decoy_scan`).
- Gives the proxy and tool broker the same rules for identifying clipboard writes and production targets, and for checking whether a required snapshot is supported. Clipboard findings use a keyed digest and contain no clipboard contents.
- Strict JSON parsing with depth and size caps.

## Use it

```sh
cargo test -p grdr-llm-proto --locked
```

## Related

- [`grdr-proxy`](../../programs/grdr-proxy/): the main caller.
- [`grdr-mcp-proto`](../grdr-mcp-proto/): the same job for Model Context Protocol (MCP) tool traffic.
- [`grdr-broker`](../grdr-broker/): mediates model calls.
