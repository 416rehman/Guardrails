# grdr-fastpath

A tiny, dependency-free checker that can still say Allow or Deny when nothing else is running.

## Who uses it

The hook program (`grdr-hook`) and other thin programs that sit in an agent's path. They use it when the background service is slow or not reachable, so an agent action is never left undecided.

## What it does

- Scans a hook request quickly and flags risky patterns such as a subshell, backticks, encoded commands, pipe-to-shell, recursive force, credential paths and control-file paths. Scanning is capped at a fixed number of bytes.
- Reads and writes the compact binary "floor" file: a small table of rules the daemon compiles and signs ahead of time.
- Evaluates that table against an action class, agent and target, and returns a fast verdict (`evaluate_failsafe`, `evaluate_floor_entries`).

## Use it

```toml
grdr-fastpath = { workspace = true }
```

```sh
cargo test -p grdr-fastpath --locked
```

## Limits

It only knows what the floor table holds. It does not run Cedar, track sessions or look at file contents. Full decisions come from [`grdr-core`](../grdr-core/) through the daemon.

## Related

- [`grdr-browser-wasm`](../../platform/browser-ext/wasm-core/): browser-extension WebAssembly bindings over the fast-path floor.
- [`grdr-wire`](../grdr-wire/): reads the signed floor file.
- [`grdr-hook`](../../programs/grdr-hook/): the main caller.
