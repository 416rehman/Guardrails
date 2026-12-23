# schema

The registry of health codes Guardrails reports, as data.

## Who uses it

Contributors who add a condition or a reason, and operators who want to see which codes a device can report.

## What is here

| File | What it holds |
| --- | --- |
| `health.toml` | Each health condition with its severity and scope, and each reason a sensor can report below full coverage |

A code is a stable name. `health.<code>.meaning`, `health.<code>.cause` and `health.<code>.fix` in [`contracts/interface/strings/src/health.mf2.toml`](../contracts/interface/strings/src/health.mf2.toml) say what it means, why it happens and what to check, in every shipped language. `grdr status`, `grdr doctor` and the console show those words, and `--json` output carries the code itself. For sensor coverage, see [Restore sensor coverage](../resources/docs/content/runbooks/sensor-coverage.md).

## Add a code

1. Add the entry to `health.toml`.
2. Regenerate the Rust definitions: `cargo test -p grdr-schema --locked -- --ignored regenerate_health_registry`.
3. Add its three tokens, and their translations, under `contracts/interface/strings/`, then run `cargo run -p grdr-interface-gen`. It refuses a code with a missing token or translation.
4. For a condition of severity `degraded` or `critical`, add or extend a runbook under `resources/docs/content/runbooks/`.

## Related

- [`grdr-schema`](../crates/grdr-schema/): reads `health.toml` as `grdr_schema::health`.
- [`grdr-interface-gen`](../crates/grdr-interface-gen/): checks the tokens.
