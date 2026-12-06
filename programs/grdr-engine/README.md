# grdr-engine

The program that actually decides. [`grdr-daemon`](../grdr-daemon/) starts it as a child and sends it action attempts; it returns Verdicts.

## Who uses it

Only the daemon. You do not start it yourself except to test.

## What it does

- Reads framed messages from standard input and writes answers to standard output, over pipes the daemon created.
- Runs the policy engine ([`grdr-core`](../../crates/grdr-core/)) with the loaded packs, Grants and kill switch.
- Answers an attempt sent under an older or newer policy without deciding it, so a policy change that crosses a decision on the pipe never stops the engine; the daemon then fails that one attempt closed.
- Keeps session state, such as what a session already read, in a bounded least-recently-used table (`--max-sessions`).
- Holds no signing keys. It returns unsigned results and records, and the daemon signs and stores them.

## Use it

```sh
cargo run -p grdr-engine -- --self-test
cargo test -p grdr-engine --locked
```

Other options: `--max-sessions` and `--device-id` (default `local-endpoint`).

## Related

- [`grdr-core`](../../crates/grdr-core/): the decision logic.
- [`grdr-wire`](../../crates/grdr-wire/): the frame format.
