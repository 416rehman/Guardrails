# grdr-interface-gen

A generator. It reads the interface source files in [`contracts/interface/`](../../contracts/interface/) and writes the code and data that the programs and the web app compile in, so that every surface shows the same words, icons and colours.

## Who uses it

Contributors who change wording, routes, icons, shortcuts or colours. Customers never run it.

## What it writes

- Rust: the string catalogue for [`grdr-strings`](../grdr-strings/) and the message and presentation tables for [`grdr-messages`](../grdr-messages/), and the `RouteId` enum in [`grdr-ui-model`](../grdr-ui-model/) (every device-scope console route, used by the desktop app, the tray, `grdr console open` and `grdr://open/<id>` links).
- Web: the translation module and the route tree for `@grdr/i18n` (`routes.generated.ts`: route ids, paths, typed search keys, the rail, area and settings navigation, breadcrumb trails, palette entries and the live-topic to query-key map), and the colour tokens for `@grdr/tokens` (CSS and TypeScript).
- Everything derived from the catalogue agent entries (`packs/catalogue/agents/`): the agent control and L0 image lists, the `packs/l0/` exports, the fast-floor needle tables of `grdr-model` and `grdr-fastpath`, the launcher environment markers, the macOS sensor table and `contracts/interface/generated/agent-support.json`.
- Data files in `contracts/interface/generated/`: routes, shortcuts, notifications, the CLI contract, the terminal colour palette, the email colour tokens and the desktop theme.

It checks the sources before writing (for example a missing icon reference, a duplicate shortcut, or a string file that breaks its rules) and refuses to follow symlinks. Every health condition and sensor reason in [`schema/health.toml`](../../schema/health.toml) must have its `health.<code>.meaning`, `.cause` and `.fix` tokens in `contracts/interface/strings/src/`, and a translation of each in every shipped language; a token for a code the registry does not list is refused too.

## Route checks

`routes.toml` (schema 2) is refused, with a message that says how to fix it, when a route:

- has no parent, names a parent that does not exist, or sits under the wrong kind of row (a page under a page, a tab inside a tab);
- has no template, no icon (areas, pages, objects and flows), or names an icon or language token that does not exist;
- is an object or page with child tabs or pages but no `default_child`, or names a `default_child` that is not one of them;
- is more than three routed levels deep (area, page, tab), or gives a row more than seven tabs;
- repeats a segment, an order or an id among its siblings;
- names a `requires`, `permission`, search fragment, live topic or attention count that is not declared, or a requirement or permission of another realm (operator and console never share them);
- widens its parent's scopes, or renders on a surface its parent does not.

Each check has a fixture in `tests/fixtures/routes/`. The generator also scans `web/apps`, `web/packages` and `desktop/grdr-desktop/src` and fails when code writes a console path as a string (`"/inventory/devices"`) instead of navigating by route id, or links to `grdr://open/<id>` with an id the registry does not have.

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
