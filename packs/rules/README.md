# rules

The Essentials rules with their full annotations: the strongest Mode, the minimum approval strength, what happens if the answer is lost, the message shown to the person and the steer given to the agent.

## What it contains

- `essentials-parity.cedar`: nine `forbid` rules. They are the same protections as [`essentials`](../essentials/) plus a rule for editing control files from an unattributed process. Each rule has `@max_mode` (`Block` or `Ask`), `@min_grade`, `@on_loss`, `@message` and `@steer`.
- `session-label-scopes.yaml`: declares which session labels follow observed process edges (`lineage`) into child sessions and which stay local to one session (`session`).
- `pack.toml`: the pack manifest, with id `grdr.essentials`.

## How it is used

The engine compiles this file into the built-in Essentials pack and merges it with the signed copy in [`../essentials`](../essentials/) (`canonical_essentials_pack` in `grdr-core`). Edit both when you change an Essentials rule, and run the tests below.

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

## Related

- [`essentials`](../essentials/): the signed copy and the test vectors.
