# cloud

Asks for approval before an agent runs powerful cloud administration commands.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/cloud.cedar`: the rules below.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `cloud.unverified-admin-request` | Ask | Privileged cloud API calls against tenants that are not verified |
| `cloud.destructive-cli` | Ask | Cloud IAM (access management) changes and cluster-destroy commands |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`destructive`](../destructive/): local deletes and wipes.
