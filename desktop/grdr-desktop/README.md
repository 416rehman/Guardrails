# grdr-desktop

The Guardrails desktop app: a native window, drawn on the GPU with the Rune toolkit, where a person sees how their agents are protected and what Guardrails decided.

## Who uses it

People who run agents on their own machine, and contributors working on the desktop experience.

## Screens

Home, First run, My activity (with the "why" card that explains a Verdict), Rules, Privacy and Settings, with a collapsible side rail and light and dark themes. Every visible string is a language token from [`grdr-strings`](../../crates/grdr-strings/) (the `desktop.*` tokens in [`contracts/interface/strings/src/desktop.mf2.toml`](../../contracts/interface/strings/src/desktop.mf2.toml)), read through `words.rs` in the person's language, and the screens' data comes from [`grdr-ui-model`](../../crates/grdr-ui-model/). Radii, icon sizes, control heights and spacing come from [`contracts/interface/tokens.json`](../../contracts/interface/tokens.json) through `tokens.rs`, so a translation or a design change touches one file and no screen.

## Use it

The app is its own Cargo workspace, outside the main one, and needs the pinned Rune source (a git dependency), so the first build downloads it.

```sh
cargo run --manifest-path desktop/grdr-desktop/Cargo.toml
cargo test --manifest-path desktop/grdr-desktop/Cargo.toml
```

The tests build every screen in both themes and check that the side rail navigates. `tests/token_guard.rs` fails the build when a screen or kit file holds an English literal, a raw radius or a raw icon size.

## What works today

The window, navigation, themes and every screen above render.

The Home screen reads waiting approvals from the local Guardrails service. Each row shows the required grade and expiry. Select Review to open the native approval prompt. Answers and expirations appear on the next refresh.

## Related

- [`rune-patches`](../rune-patches/): the small patch set applied to the pinned Rune source.
- [`grdr-tray`](../../programs/grdr-tray/): decides when the desktop falls back to the web view.
