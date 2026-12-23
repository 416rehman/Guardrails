# grdr-engine

The program that actually decides. [`grdr-daemon`](../grdr-daemon/) starts it as a child and sends it action attempts; it returns Verdicts.

## Who uses it

Only the daemon. You do not start it yourself except to test.

## What it does

- Reads framed messages from standard input and writes answers to standard output, over pipes the daemon created.
- Runs the policy engine ([`grdr-core`](../../crates/grdr-core/)) with the loaded packs, Grants and kill switch.
- Resolves a relative file path against the working directory the daemon forwards, so path rules see where the file really is.
- Answers an attempt sent under an older or newer policy without deciding it, so a policy change that crosses a decision on the pipe never stops the engine; the daemon then fails that one attempt closed.
- Keeps session state, such as what a session already read, in a bounded least-recently-used table. The step counter table holds `endpoint.session.hot_engine_counters` entries (`contracts/limits.toml`) unless `--max-sessions` sets another size; the policy engine's session table is sized by `hot_tracked_sessions` and never evicts a session that carries a label.
- Answers every request in one frame: a reply whose records would not fit is replaced by a Block for the same request (`system.request-too-large`, `GRDR-ENGINE-0008`), so one oversized action never costs the channel or a restart.
- Discovers agents for the daemon. It receives the catalogue packs the daemon verified and layers them over the catalogue built into the release (`catalogue_packs_sync`), answers with the paths and model hosts to look at, then runs the four discovery passes over the files and process table the daemon captured (`discover`). It never reads the disk itself. Errors carry `GRDR-ENGINE-0010` and leave the engine running.
- Plans hook installs and repairs for the daemon (`hook_reconcile`). It runs the `grdr-agents` installer over the captured snapshot against a recording filesystem and returns the writes it would make, never touching the disk. Managed-settings locations come only from the built-in catalogue.
- Holds no signing keys. It returns unsigned results and records, and the daemon signs and stores them.

## Use it

```sh
cargo run -p grdr-engine -- --self-test
cargo test -p grdr-engine --locked
```

Other options: `--max-sessions` (overrides the limits file) and `--device-id` (default `local-endpoint`).

## Related

- [`grdr-core`](../../crates/grdr-core/): the decision logic.
- [`grdr-wire`](../../crates/grdr-wire/): the frame format.
