# grdr-interface-gen

A generator. It reads the interface source files in [`contracts/interface/`](../../contracts/interface/) and writes the code and data that the programs and the web app compile in, so that every surface shows the same words, icons and colours.

## Who uses it

Contributors who change wording, routes, icons, shortcuts or colours. Customers never run it.

## What it writes

- Rust: the string catalogue for [`grdr-strings`](../grdr-strings/) and the message and presentation tables for [`grdr-messages`](../grdr-messages/).
- Web: the translation module for `@grdr/i18n` and the colour tokens for `@grdr/tokens` (CSS and TypeScript).
- Everything derived from the catalogue agent entries (`packs/catalogue/agents/`): the agent control and L0 image lists, the `packs/l0/` exports, the fast-floor needle tables of `grdr-model` and `grdr-fastpath`, the WASM Essentials pack, the launcher environment markers, the macOS sensor table and `contracts/interface/generated/agent-support.json`.
- Data files in `contracts/interface/generated/`: routes, shortcuts, notifications, the CLI contract, the terminal colour palette, the email colour tokens and the desktop theme.

It checks the sources before writing (for example a missing icon reference, a duplicate route id or shortcut, or a string file that breaks its rules) and refuses to follow symlinks.

## Use it

Run from the repository root.

```sh
cargo run -p grdr-interface-gen            # regenerate everything
cargo run -p grdr-interface-gen -- --check # fail if generated files are stale
cargo test -p grdr-interface-gen --locked
```

`--root <dir>` points it at another checkout.

## Related

- [`contracts/interface`](../../contracts/interface/): the source files.
- [`web/packages/i18n`](../../web/packages/i18n/) and [`web/packages/tokens`](../../web/packages/tokens/): receive its output.
