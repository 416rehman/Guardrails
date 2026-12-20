# grdr-proxy

A local network proxy that lets Guardrails see and judge the traffic an agent sends to model providers, Model Context Protocol (MCP) servers and the web.

## Who uses it

Developers and IT staff, to cover agents that do not offer a hook, and to watch model traffic.

## Use it

```sh
cargo run -p grdr-proxy -- --http-port 18080 --tunnel-port 18081
```

Point an agent's base URL at `http://127.0.0.1:18080` or `http://[::1]:18080`, or send its connections through the CONNECT or SOCKS5 listener on port 18081. Each port listens on the available loopback addresses. On an IPv4-only host, both services remain available on `127.0.0.1`. Use `--loopback-mode dual-stack` to require both addresses on each port. If a port has no available loopback address or a bind fails for another reason, such as the address already being in use, startup fails.

If a program refuses the inspection certificate, the proxy lets connections from that running process to the host pass through for up to 24 hours once it verifies the process. This works on Linux, Windows and macOS. If the operating system cannot identify the process, the proxy keeps inspecting the host and reports the coverage gap.

Other options: `--daemon-endpoint`, `--local-endpoint`, `--control-endpoint`, `--state-dir`, `--protected`, `--timeout-ms`, `--otlp-collector-url`, `--web-bot-auth-seed-env`, `--signature-agent`, `--selective-tls-mitm`, `--gateway-secret-env`.

## What it does

- **HTTP gateway**: an explicit base-URL endpoint for model providers, with adapters declared in data.
- **OTLP (OpenTelemetry) receiver**: accepts OpenTelemetry data from agents on loopback, hides secrets in it with the shared lists in [`packs/lists`](../../packs/lists/) (`content-recognisers.yaml`, `secret-markers.yaml`) and can ship it to your collector (`--otlp-collector-url`). If the lists cannot be loaded, every value is hidden.
- **MCP relay**: forwards MCP traffic and judges tool calls.
- **Tunnel listener**: CONNECT and SOCKS5, reading the TLS hello to learn the destination. Break-and-inspect of TLS is off unless `--selective-tls-mitm` is given, and then works only in the Protected profile, using an ephemeral certificate authority.
- Checks every outgoing destination against the outbound policy and blocks private addresses.
- Can sign outgoing requests as a bot (the HTTP message signature standard, RFC 9421, as used by Web Bot Auth) and can inject credentials brokered by [`grdr-identity`](../../crates/grdr-identity/).
- Decoy credentials: flags a registered decoy value if it appears in traffic.
- Checks the external image links in assistant responses (streamed and whole-body) before they reach the agent. The scan window, the lookback, the link and label lengths and the cap on distinct links are the `[endpoint.proxy_mitm]` keys of [`contracts/limits.toml`](../../contracts/limits.toml); a response past a cap is refused.
- Asks the daemon for decisions and falls back to the signed floor file.

## Related

- [`grdr-llm-proto`](../../crates/grdr-llm-proto/), [`grdr-mcp-proto`](../../crates/grdr-mcp-proto/): the protocol parsers.
- [`grdr-daemon`](../grdr-daemon/): the decision service.
