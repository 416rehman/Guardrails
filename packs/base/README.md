# base

The baseline every other pack builds on: attributed agent sessions and device processes are permitted unless another pack forbids the action, and a frozen session can do nothing.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/base.cedar`: the rules below.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `base.permit-session` | Block | Baseline permit for agent sessions, subject to every forbid rule |
| `base.permit-process` | Block | Baseline permit for device processes, subject to every forbid rule |
| `base.frozen-session` | Block | A frozen session cannot run further actions until it is released |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`essentials`](../essentials/): the default forbid rules.
- [`grdr-core`](../../crates/grdr-core/): the engine.
