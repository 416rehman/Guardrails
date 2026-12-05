# web

Rules for the browser Console and Operator apps (`web/`). The root `AGENTS.md` applies as well; this file adds what is specific here.

## Rules
- Use `pnpm` only, never `npm`, `npx`, `yarn` or `bun` (`structure-check` refuses them).
- Never add `next`, `nuxt`, `express`, `fastify`, `koa`, `@nestjs/*`, `prisma`, `drizzle-orm`, `mongodb` or `mongoose` (`docs-check` refuses them in `web/**/package.json`). Changing a chosen framework starts with an update to `docs/design/`.
- Before any interface change read `ui-architect`, `grdr-interface` and `signs-of-ai-design`. Enforce the six Platform Personality Pillars and the Porcelain Light / Carbon Obsidian palette from `signs-of-ai-design` and `grdr-visual-audit`: `360°` minimal rings, slender bars with matching legends, quiet inline statuses, un-underlined resting `EntityLink`, no wallpaper, stripe or pill clutter. Use the canonical components (`grdr-ui-primitives`).
- `ui-architect` principles: exponential spacing tokens, Lucide icons (never emojis), smart defaults (never empty forms), ethical friction on high-stakes approvals, inert rendering of untrusted text, no third-party CDN, trackers or fonts.
- Every screen is responsive at mobile (`390px+`), tablet (`768px+`) and desktop (`1280px+`): no page-level horizontal overflow, touch-friendly controls, adaptive navigation and grids.
- Web UI PRs carry real rendered desktop and `*-mobile.png` captures, taken locally against the running app and uploaded, never committed (root `AGENTS.md`, `grdr-visual-audit`).

## Test and lint
`node scripts/dev/build-pool.mjs verify --cwd <wt>` runs the typecheck and tests of the packages and apps you touched, plus the root `tsc` and `vitest` suite that imports them; `--plan` prints them. Manual extras:
- One test file while iterating: `pnpm --dir web exec vitest run <file>`.
- The production build, which the gate does not run: `pnpm --dir web run build`.
- Browser tests against a live server: `pnpm --dir web run test:e2e`.
