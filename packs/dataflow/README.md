# dataflow

Follows data through a session: what an agent read earlier decides whether it may send data out now.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/dataflow.cedar`: the rules below.
- `lists/`: `sink-classes.yaml`, which destinations count as sinks.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `dataflow.sensitive-to-sink` | Block | Sending data to an external sink after credential access |
| `dataflow.untrusted-web-exfil` | Ask | Outbound traffic after the session read untrusted web content |
| `dataflow.llm-non-tenant` | Ask | Sending session data to an unverified model endpoint outside your organisation |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`egress`](../egress/): rules about the destination itself.
