# grdr-gateway

The adapters that let other AI gateways ask Guardrails whether an action may go ahead: LiteLLM, agentgateway, Agent Router, Kong and OpenID AuthZEN.

## Who uses it

The server and the endpoint proxy. Both answer the same gateways with the same rules, so the rules live here once.

## What it does

- Holds the adapter manifest (`manifests/gateway_adapters.json`): each adapter's name, how it fails (always closed unless the deployment opts in), how much Guardrails can see and control through it, the headers a request may never carry, and the template and master-key tokens a payload may never contain.
- Turns each vendor's request into one `NormalizedGatewayRequest` (session, agent, action class, target and the texts to inspect). The parser is strict: size, nesting and string-count bounds come from the host, unknown adapters are refused, and a request cannot ask for `on_failure: open`.
- Builds each vendor's reply for a Verdict (`adapter_reply`): AuthZEN and LiteLLM carry a denial in a 200 body, the rest answer 403.

The crate opens no socket and holds no policy. The host proves who is calling, passes a `GatewayCaller` (a credential bound to one session, or a deployment-wide one), asks its own decision engine and sends the reply.

## Use it

```sh
cargo test -p grdr-gateway --locked
```

## Related

- [`grdr-server`](../../programs/grdr-server/): serves the adapters for a team.
- [`grdr-proxy`](../../programs/grdr-proxy/): serves them on one machine.
