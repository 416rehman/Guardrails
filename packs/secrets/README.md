# secrets

Guards credential material: stores, private keys, secrets pasted into commands and decoy credentials.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/secrets.cedar`: the rules below.
- `lists/`: `secret-paths.yaml`, the paths and file names that hold secrets.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `secrets.cred-store-read` | Ask | Reading credential stores or private key material |
| `secrets.credential-redact` | Ask | Inline secrets must be redacted or swapped for brokered credentials |
| `secrets.honeytoken-trap` | Block | Touching decoy credentials |
| `secrets.undetermined-cred-store` | Ask | Reading credential stores from an unattributed process |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`credential-locator`](../credential-locator/): finds where credentials live.
