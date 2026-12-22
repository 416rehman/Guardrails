# ui-model (WebAssembly)

The browser's copy of the Activity Lens and filter checker. It is `grdr-ui-model` built for `wasm32-unknown-unknown`, so the browser runs the same Rust code as the server and the desktop app and answers "is this filter valid, and why not" the same way.

## Who uses it

The console's Lens worker ([`web/packages/api/src/lens`](../../packages/api/src/lens/)). The worker loads this module in a Web Worker so typing in the filter bar never blocks the page.

## What it does

- Checks a filter as the person types and says why it is refused ("Unknown field `agnt`. Did you mean `agent_name`?").
- Rewrites a filter to its one canonical spelling, so equal filters share one cache entry and one link.
- Reads and writes the Activity search keys of a link (`range`, `filter`, `group`, `cmp`, `turn`, `detail`, `only`, `selected`, `sv`) and applies one change to a Lens.

The module holds no logic of its own. It passes JSON in and out of `grdr-ui-model` through a small word-sized interface, so it needs no generated bindings.

## Use it

```sh
pnpm --dir web run build:wasm      # writes target/wasm32-unknown-unknown/release/grdr_ui_model_wasm.wasm
pnpm --dir web run test            # builds the module, then runs the tests against it
```

## Related

- [`crates/grdr-ui-model`](../../../crates/grdr-ui-model/): the Rust code this wraps.
- [`contracts/interface/lens.toml`](../../../contracts/interface/lens.toml): the range grammar it follows.
