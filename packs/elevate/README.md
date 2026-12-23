# elevate

Asks for approval before an agent gains more privilege.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/elevate.cedar`: the rules below.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `elevate.route` | Ask | Direct privilege elevation routes |
| `elevate.sudo-exec` | Ask | Running `sudo`, `doas` or `runas` from an agent |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`essentials`](../essentials/): includes `essentials.elevate`.
