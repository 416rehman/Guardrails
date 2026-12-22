# web

The browser interfaces for Guardrails: the Console for your organisation and the separate Operator app for whoever runs the deployment. It is a `pnpm` workspace of two apps and five shared packages, written in TypeScript with React 19 and built with Vite.

## Who uses it

Contributors working on the interface. Customers use the built result, which `grdr-server` serves.

## What is here

| Path | What it is |
| --- | --- |
| [`apps/console`](apps/console/) | The Console |
| [`apps/operator`](apps/operator/) | The Operator app |
| [`packages/api`](packages/api/) | The typed client for the server's API |
| [`packages/ui`](packages/ui/) | The component layer, built on the Astryx design system |
| [`packages/kit`](packages/kit/) | Guardrails-specific parts built from `ui` |
| [`packages/i18n`](packages/i18n/) | Translated text and formatting |
| [`packages/tokens`](packages/tokens/) | Design tokens: spacing, fonts and colours |
| [`wasm/ui-model`](wasm/ui-model/) | `grdr-ui-model` built for the browser: the Lens and filter checker the console's worker runs |
| `tests/` | Unit tests for the apps (Vitest) |
| `e2e/` | Browser tests (Playwright) that run against a live server |

## Use it

Use `pnpm` only. From the repository root:

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web run dev            # Console on http://localhost:5173
pnpm --dir web run dev:operator   # Operator on http://localhost:5174
pnpm --dir web run typecheck
pnpm --dir web run test
pnpm --dir web run build:wasm     # builds the Lens module the worker loads
pnpm --dir web run build          # writes web/dist and web/dist-operator
pnpm --dir web run test:e2e       # needs a running server and Playwright browsers
```

The dev servers proxy `/grdr.*` calls to a `grdr-server` on `127.0.0.1:8787` (Console) or `127.0.0.1:8788` (Operator). Start one first; see [`programs/grdr-server`](../programs/grdr-server/).

## Rules for new code

- An app takes interface parts from the shared packages, and only `packages/ui` imports Astryx.
- A visible sentence is a language token from [`contracts/interface/strings`](../contracts/interface/strings/), not a string typed into the app. Some existing screens, such as the Operator app's page descriptions, still have literal text.
- `packages/ui/exceptions.toml` lists the few places a library other than Astryx is allowed, with the reason for each.

## Related

- [`contracts/interface`](../contracts/interface/): the words, icons, routes and colours.
- [`grdr-interface-gen`](../crates/grdr-interface-gen/): generates the i18n and token packages' output.
