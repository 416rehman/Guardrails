# supply-chain

Guards how software gets onto the machine and out of it.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/supply-chain.cedar`: the rules below.
- `lists/`: `supply-chain-patterns.yaml`, the command patterns to match.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `supply-chain.pipe-to-shell` | Block | Piping a remote script straight into a shell |
| `supply-chain.package-publish` | Ask | Publishing to a package registry |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`grdr-intel`](../../crates/grdr-intel/): threat-intelligence feeds and lookup.
