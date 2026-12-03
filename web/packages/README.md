# packages

The shared building blocks of the web apps. Each folder is a `pnpm` package inside the `web` workspace and is used by [`apps/console`](../apps/console/) and [`apps/operator`](../apps/operator/).

| Package | Name | What it is |
| --- | --- | --- |
| [`api`](api/) | `@grdr/api` | Typed client for the server's API |
| [`i18n`](i18n/) | `@grdr/i18n` | Translated text, locales and formatting (generated) |
| [`tokens`](tokens/) | `@grdr/tokens` | Spacing, fonts and colours as CSS and TypeScript (generated) |
| [`ui`](ui/) | `@grdr/ui` | The component layer over the Astryx design system |
| [`kit`](kit/) | `@grdr/kit` | Guardrails parts built from `ui`: mode control, verdict badge, approval card and others |

Run the packages' tests and type checks from the repository root:

```sh
pnpm --dir web run test
pnpm --dir web run typecheck
```
