# i18n

`@grdr/i18n`: the text, locales and formatting for the web apps.

## What it offers

- `t(key, args, locale)` and `lookupMessage` to get a sentence in the current or a chosen locale.
- The locale list, locale switching and document direction, including right-to-left Arabic (`SUPPORTED_LOCALES`, `setLocale`).
- The generated route tree (`routes.generated.ts`) and its helpers (`routeTitle`, `routePath`, `validateRouteSearch`, `documentTitle`), the icon and presentation registries, and the vocabulary terms the apps show.

`src/generated.ts` is generated from [`contracts/interface`](../../../contracts/interface/) by [`grdr-interface-gen`](../../../crates/grdr-interface-gen/). Do not edit it; change the source files and run `cargo run -p grdr-interface-gen`.

## Use it

```sh
pnpm --dir web run test
```

## Related

- [`grdr-strings`](../../../crates/grdr-strings/): the same text for Rust programs.
