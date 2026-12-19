# resources/docs

The static Guardrails user documentation site, built with Fumadocs on TanStack Start (Vite + React 19 + MDX). It prerenders every page to HTML under `dist/<version>/` at `/docs/<version>/`, writes Markdown twins at `<url>.md` plus `llms.txt` and `llms-full.txt`, builds an offline browser search index per locale and version, and renders English (`en-US`, LTR) and Arabic (`ar`, RTL, plus `ar-XB` pseudo-locale behind a build flag).

## Who uses it

Guardrails users and operators reading documentation online or behind airgapped/offline networks, and contributors maintaining documentation chrome and content.

## What is here

| Path | What it is |
| --- | --- |
| `package.json` | Pinned Fumadocs, TanStack Start, React 19, and workspace package dependencies |
| `content/` | The documentation pages (`.md` and `.mdx`), grouped in sections, with per-folder `meta.json` ordering. `reference/_generated/` is written by `node scripts/check-docs-gen.mjs --write` |
| `src/` | Routes, token-mapped styles, static search endpoints, version/locale helpers, and MDX components |
| `scripts/` | Build orchestration (`--version <ver>`), Markdown twins, `llms.txt`, and `versions.json` emitter |
| `tests/` | Vitest unit/output/CSS verification suite and Playwright E2E checks against built static HTML |

## Use it

Run from the repository root with `pnpm`:

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir resources/docs typecheck
pnpm --dir resources/docs test
pnpm --dir resources/docs build -- --version next
pnpm --dir resources/docs build -- --version 0.1
```

To verify the `ar-XB` pseudo-locale build used in CI:

```sh
pnpm --dir resources/docs build -- --version next --pseudo-locales
```

## Related

- [`resources/AGENTS.md`](../AGENTS.md): hard constraints (tokens, language tokens, logical CSS, zero third-party requests, kept Fumadocs MDX components).
- [`contracts/interface/`](../../contracts/interface/): brand manifest, design tokens, locales registry, and `.mf2.toml` strings.
- [`lifecycle.toml`](../../lifecycle.toml): release lines and end-of-life metadata driving `versions.json`.
- [`contracts/limits.toml`](../../contracts/limits.toml): `[docs] max_site_versions` cap.
