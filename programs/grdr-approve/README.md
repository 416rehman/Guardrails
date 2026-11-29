# grdr-approve

The helper that will show the person at the keyboard an approval prompt when Guardrails needs a yes or no.

## Who uses it

Developers working on the approval flow. It is not part of a working approval path yet.

## Use it

```sh
cargo run -p grdr-approve -- --preview --json
```

This prints the prompt data as JSON. Without `--preview --json` it prints one line summarising the prompt. `--request-id` sets the request id shown.

## What works today

- Builds the prompt data: a title, the rule, the agent, the action and the target, with the target text cleaned of control and direction-changing characters so it cannot disguise itself.
- Applies a short delay before the approve button can be used (`1000` ms, and `2000` ms for irreversible actions) and records the strength of approval required: a click, a check that a person is present, or a step-up.

## Not built yet

- It does not open a window or an operating-system dialog, and it does not return the answer to the daemon.
- The prompt it builds is a fixed sample, not a live request from the daemon.

## Related

- [`grdr-ui-model`](../../crates/grdr-ui-model/): the view data it shares with the tray and desktop app.
- [`grdr-tray`](../grdr-tray/): the status helper.
