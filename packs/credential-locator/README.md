# credential-locator

Describes where credentials are kept on a machine (dotenv files, Docker and Kubernetes config, netrc, agent token stores and more), and the rules for touching them.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/credential-hygiene.cedar`: the rules below.
- `lists/`: `locators.yaml` (46 locator entries: store kind, path patterns and a pattern for the secret) `hygiene-rules.yaml` (12 hygiene checks, each with a default Mode of `Watch`) and `secret-markers.yaml` (token prefixes such as `sk-`, `ghp_` and `AKIA`, and the header names whose values are always hidden).
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `cred-locator.honeytoken-trap.file` | Block | Touching decoy credential files |
| `cred-locator.honeytoken-trap.cred` | Block | Using decoy credentials |
| `cred-locator.store-read.file` | Ask | Direct access to discovered credential store files |
| `cred-locator.store-read.cred` | Ask | Direct access to discovered credential bindings |


The locator list is built into [`grdr-agents`](../../crates/grdr-agents/) and [`grdr-broker`](../../crates/grdr-broker/) as well, so inventory and secret detection use the same data. [`grdr-export`](../../crates/grdr-export/) hides a value before it leaves for a log or security tool when it starts with a prefix from `secret-markers.yaml` or a locator `prefix`; to hide a new key format, add its prefix to `secret-markers.yaml`.


## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../docs/extending/adding-a-rule-or-pack.md).

## Related

- [`secrets`](../secrets/): the credential rules.
