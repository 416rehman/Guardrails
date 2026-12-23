# grdr-policy-ref

A second, independent implementation of the Verdict logic, used only to check that the main engine gives the same answers.

## Who uses it

Contributors and the conformance suite. It is not part of any shipped program.

## What it does

It reimplements, in a deliberately simple way, how a Mode and the matching rules turn into a Verdict (`evaluate_ref`, `derive_verdict`, `degrade_verdict`), how layered Modes resolve (`ref_resolve_layers`, one rule at a time, checked against `grdr-core` by a property test over generated layer stacks), and how list containment is checked. It also derives the Cedar `context.schedule` record (`ref_schedule_context`) from a Unix timestamp and fixed-offset windows with plain integer arithmetic, to check the window logic of [`grdr-core`](../grdr-core/). It depends only on [`grdr-model`](../grdr-model/) and does not use the Cedar library, so a bug in one implementation is unlikely to appear in both.

## Use it

```sh
cargo test -p grdr-policy-ref --locked
```

[`grdr-conformance`](../grdr-conformance/) runs both implementations over the same inputs and compares the answers.

## Limits

It covers the decision rules the conformance suite checks, not every feature of [`grdr-core`](../grdr-core/). It has no I/O.

## Related

- [`grdr-core`](../grdr-core/): the engine it is checked against.
