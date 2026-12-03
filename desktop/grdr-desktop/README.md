# grdr-desktop

The Guardrails desktop app: a native window, drawn on the GPU with the Rune toolkit, where a person sees how their agents are protected and what Guardrails decided.

## Who uses it

People who run agents on their own machine, and contributors working on the desktop experience.

## Screens

Home, First run, My activity (with the "why" card that explains a Verdict), Rules, Privacy and Settings, with a collapsible side rail and light and dark themes. Text comes from [`grdr-strings`](../../crates/grdr-strings/) and the screens' data from [`grdr-ui-model`](../../crates/grdr-ui-model/).

## Use it

The app is its own Cargo workspace, outside the main one, and needs the pinned Rune source (a git dependency), so the first build downloads it.

```sh
cargo run --manifest-path desktop/grdr-desktop/Cargo.toml
cargo test --manifest-path desktop/grdr-desktop/Cargo.toml
```

The tests build every screen in both themes and check that the side rail navigates.

## What works today

The window, navigation, themes and every screen above render.

## Not built yet

The app starts from `AppVm::demo()`, a fixed sample state in `grdr-ui-model`. It is not connected to the daemon, so it shows sample data and not your real agents, and changes you make in it are not sent anywhere.

## Related

- [`rune-patches`](../rune-patches/): the small patch set applied to the pinned Rune source.
- [`grdr-tray`](../../programs/grdr-tray/): decides when the desktop falls back to the web view.
