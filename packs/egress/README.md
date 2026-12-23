# egress

Controls what leaves the machine: cloud metadata endpoints, uploads and unusual ports.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/egress.cedar`: the rules below.
- `lists/`: `egress-destinations.yaml`, the destination lists.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `egress.metadata-ssrf` | Block | HTTP requests to cloud instance metadata endpoints |
| `egress.metadata-ssrf-connect` | Block | Raw connections to cloud metadata endpoints |
| `egress.metadata-ssrf-exec` | Block | Shell commands that target cloud metadata endpoints |
| `egress.external-upload` | Ask | Outbound uploads and paste sites |
| `egress.nonstandard-port` | Ask | Outbound connections to non-HTTP ports |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`dataflow`](../dataflow/): data leaving after a secret was read.
