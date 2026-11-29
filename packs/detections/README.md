# detections

46 detection rules for agent behaviour that looks wrong, plus the list of response actions a rule can trigger. Where the policy packs decide whether one action is allowed, a detection looks at what happened and flags it.

## What it contains

- `rules/det-01-...yaml` to `det-46-...yaml`: one rule per file in a Sigma-style YAML format (`title`, `logsource`, `detection`, `falsepositives`, `tags`). 11 are marked `stable` and 35 `test`.
- `response-actions.yaml`: ten actions with what each needs, whether it can be undone and how far it can reach: deny, hold for a Grant, freeze or end a session, cut a session's network access, quarantine a config file, disable an artefact by digest, revoke brokered leases, capture evidence and restore workspace files. All are listed with `mode: simulate`.
- `pack.toml` and `signature.json`: the manifest and the signature.

Examples of what the rules look for: writes to agent control files, reading credential stores, shell commands that are hard to parse, a tool switch right after a denial, secrets read and then sent out, typosquatted packages, Model Context Protocol (MCP) tool drift, hidden Unicode in tool descriptions and tampering with the sensor.

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

New rules start in `Watch` and need positive and negative test fixtures; see [Adding a rule or pack](../../docs/extending/adding-a-rule-or-pack.md).

## Status

35 of the 46 rules are still marked `test`. Every response action is marked `simulate` today.

## Related

- [`l0`](../l0/): detections compiled for other tools.
- [`grdr-core`](../../crates/grdr-core/): the engine that evaluates these rules.
