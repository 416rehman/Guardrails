# website

The documentation site for Guardrails, built with Docusaurus 3. It works offline: the search index is built into the site and nothing is fetched from third-party servers.

## Who uses it

Anyone reading the docs, and contributors who change the site's look or navigation. The pages themselves are the Markdown files under [`docs/`](../docs/), not files in this folder.

## What is here

- `docusaurus.config.ts`: site settings. It reads the pages from `../docs`, serves them under `/docs`, and builds English and Arabic (right to left) versions. Broken links fail the build.
- `sidebars.ts`: the navigation tree.
- `src/pages/`: the home page and the search page. `src/css/` has the styles.
- `static/`: `llms.txt`, `llms-full.txt` and `docs-index.json`, which are generated from the docs by `node scripts/check-docs-gen.mjs --write`. Do not edit them by hand.
- `i18n/ar/`: Arabic translations of the site text.
- `scripts/run-pagefind.mjs`: builds the offline search index after the site is built.

## Use it

You need Node.js 22 or newer and `pnpm`.

```sh
pnpm --dir website install --frozen-lockfile
pnpm --dir website run start       # live preview
pnpm --dir website run build       # production build, plus the search index
pnpm --dir website run serve       # serve the built site
pnpm --dir website run typecheck
```

`pnpm --dir website run build:ar` builds the Arabic version into `build/ar`.

## Related

- [`docs/`](../docs/): the pages.
- [`scripts/`](../scripts/): `check-docs.mjs` checks the docs before they are published.
