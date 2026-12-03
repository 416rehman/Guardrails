# grdr-acp

An adapter that lets agent platforms that use open control protocols ask Guardrails for decisions: the OWASP Agent Control Standard, Microsoft agent hooks and the ACP (an agent control protocol) conductor protocol.

## Who uses it

Platform teams who run agents that speak one of those protocols and want Guardrails to be the decision point.

## Use it

Evaluate one hook request read from standard input:

```sh
echo '<json request>' | cargo run -p grdr-acp -- --hook-stdin --dialect owasp-acs
```

`--dialect` is `owasp-acs` (default), `ms-hooks` or `acp-conductor`.

Serve a continuous session over standard input and output:

```sh
cargo run -p grdr-acp -- --conductor-stdio                       # ACP conductor, JSON-RPC 2.0
cargo run -p grdr-acp -- --stdio-wire --peer-key-id <id> --peer-pub-key <base64>   # signed frames
```

Other options: `--daemon-endpoint`, `--protected`, `--timeout-ms` and `--acs-hmac-env` (the environment variable holding a shared secret for signed OWASP frames).

## What it does

- Translates each protocol's request into a Guardrails action attempt, asks the daemon, and translates the answer back.
- Fails closed: when no answer arrives in time and no signed floor file applies, the answer is a refusal.
- Checks signatures and clock skew on signed frames.

## Related

- [`grdr-daemon`](../grdr-daemon/): the decision service.
- [`grdr-hook`](../grdr-hook/): the equivalent for agents that run command hooks.
