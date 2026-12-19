# destructive

Stops commands that delete or wipe more than an agent should.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/destructive.cedar`: the rules below.
- `lists/`: `destructive-patterns.yaml`, the command patterns to match.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `destructive.delete-outside-workspace` | Ask | Recursive deletes outside the workspace |
| `destructive.shell-wipe` | Ask | Recursive force deletes and disk commands |
| `destructive.opaque-wipe` | Block | Destructive commands Guardrails cannot read |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`essentials`](../essentials/): has a shorter delete rule.
