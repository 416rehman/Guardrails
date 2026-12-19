# agents

Protects the files that control an agent and Guardrails itself, and limits nested sub-agents.

## What it contains

- `pack.toml`: the pack id and every field of an action the rules read.
- `rules/agents.cedar`: the rules below.
- `lists/`: `agent-control-files.yaml`, the folders and files that count as agent control files. It is generated from the catalogue agent entries (`packs/catalogue/agents`); do not edit it by hand; run `cargo run -p grdr-interface-gen`.
- `tests/`: test cases, each an action and the Verdict it must get.

| Rule | Strongest Mode | What it covers |
| --- | --- | --- |
| `agents.control-files-write` | Block | Modifying agent hook settings or monitoring files |
| `agents.control-config-change` | Block | Changing Guardrails configuration targets |
| `agents.uncontained-deep-spawn` | Ask | Starting uncontained nested sub-agents beyond depth 2 |
| `agents.undetermined.control-files` | Ask | Editing agent control files from an unattributed process |
| `agents.undetermined.control-config` | Ask | Changing Guardrails configuration from an unattributed process |

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

To add or change a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Related

- [`catalogue`](../catalogue/): the agents these rules apply to.
