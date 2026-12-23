# credential-locator

Describes where credentials are kept on a machine (dotenv files, Docker and Kubernetes config, netrc, agent token stores and more), and the rules for touching them.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/credential-hygiene.cedar`: the rules below.
- `lists/`: `locators.yaml` (46 locator entries: store kind, path patterns and a pattern for the secret) and `hygiene-rules.yaml` (12 hygiene checks, each with a default Mode of `Watch`).
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `cred-locator.honeytoken-trap.file` | Block | Touching decoy credential files |
| `cred-locator.honeytoken-trap.cred` | Block | Using decoy credentials |
| `cred-locator.store-read.file` | Ask | Direct access to discovered credential store files |
| `cred-locator.store-read.cred` | Ask | Direct access to discovered credential bindings |


The locator list is built into [`grdr-agents`](../../crates/grdr-agents/) and [`grdr-broker`](../../crates/grdr-broker/) as well, so inventory and secret detection use the same data.


## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`secrets`](../secrets/): the credential rules.
