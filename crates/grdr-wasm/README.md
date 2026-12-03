# grdr-wasm

JSON-in, JSON-out functions that run Guardrails policy decisions in a sandboxed host such as a browser.

## Who uses it

Developers building a browser or WebAssembly integration, and the policy tester in the web console.

## What it offers

- `evaluate_attempt_json`: judge one action attempt against packs and Grants.
- `replay_rule_json`: replay recorded attempts against a rule at a chosen Mode to see what would have changed.
- `compile_floor_json` and `evaluate_floor_json`: build and query the quick-check floor table.
- `essentials_pack_json`: the built-in Essentials pack as JSON.

All of them return a coded error as JSON when the input is invalid.

## Use it

```sh
cargo test -p grdr-wasm --locked
```

## Limits

This crate does not itself build a `.wasm` file or contain WebAssembly bindings; it is the portable Rust API. The browser extension builds its own small module from [`grdr-fastpath`](../grdr-fastpath/) in [`platform/browser-ext/wasm-core`](../../platform/browser-ext/wasm-core/).

## Related

- [`grdr-core`](../grdr-core/): the engine underneath.
- [`grdr-ffi`](../grdr-ffi/): the same single-call idea for native callers.
