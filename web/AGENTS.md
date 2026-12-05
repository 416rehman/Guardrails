# web

Rules for the browser Console and Operator apps (`web/`). The root `AGENTS.md` applies as well; this file adds what is specific here.

## Rules
- Use `pnpm` only, never `npm`, `npx`, `yarn` or `bun` (`structure-check` refuses them).
- Never add `next`, `nuxt`, `express`, `fastify`, `koa`, `@nestjs/*`, `prisma`, `drizzle-orm`, `mongodb` or `mongoose` (`docs-check` refuses them in `web/**/package.json`). Changing a chosen framework starts with an update to `docs/design/`.
- Before any interface change read `ui-architect`, `grdr-interface` and `signs-of-ai-design`. Enforce the six Platform Personality Pillars and the Porcelain Light / Carbon Obsidian palette from `signs-of-ai-design` and `grdr-visual-audit`: `360°` minimal rings, slender bars with matching legends, quiet inline statuses, un-underlined resting `EntityLink`, no wallpaper, stripe or pill clutter. Use the canonical components (`grdr-ui-primitives`).
- `ui-architect` principles: exponential spacing tokens, Lucide icons (never emojis), smart defaults (never empty forms), ethical friction on high-stakes approvals, inert rendering of untrusted text, no third-party CDN, trackers or fonts.
- Every screen is responsive at mobile (`390px+`), tablet (`768px+`) and desktop (`1280px+`): no page-level horizontal overflow, touch-friendly controls, adaptive navigation and grids.
- UI PRs (`web/`, `desktop/grdr-desktop/`, `crates/grdr-ui-model/`, `contracts/interface/brand/`) carry real rendered desktop and `*-mobile.png` captures: take them locally, never commit them, and pass them to `node scripts/dev/ship.mjs --screenshots p1,p2` or `gh pr comment <n> --attach <png>` (`grdr-visual-audit`).

## Test and lint
Run only what you touched; `node scripts/dev/build-pool.mjs verify --cwd <wt> --plan` prints the scoped commands for your diff.
- One package and the apps that use it: `pnpm --dir web --filter "...@grdr/<package>" run --if-present typecheck`, then `pnpm --dir web --filter @grdr/<package> run --if-present test`.
- One app: `pnpm --dir web --filter @grdr/<app> run typecheck`, then `pnpm --dir web exec vitest run tests/` for the app tests.
- One test file: `pnpm --dir web exec vitest run <file>`.
- Whole workspace (build config or lockfile changes): `pnpm --dir web run typecheck`, `pnpm --dir web run test`, `pnpm --dir web run build`.
- Browser tests against a live server: `pnpm --dir web run test:e2e`.
