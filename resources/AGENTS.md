# AGENTS.md (resources/)

Public web properties live under `resources/`. They are static sites built with Vite and React 19 inside the `web/` pnpm workspace (`../resources/*` in `web/pnpm-workspace.yaml`).

## Hard rules

- **Static output only.** Every route under `resources/docs` must prerender into static files under `dist/<version>/` at build time so any HTTP file server can serve `/docs/<version>/` with zero Node.js process at runtime. Fail the build if any route cannot prerender.
- **No `next` or unapproved SSR frameworks.** Never depend on `next`, `nuxt`, `sveltekit`, `remix`, `gatsby`, `express`, `koa`, `fastify`, `hono`, `@prisma/client`, `drizzle-orm`, or `typeorm`. `resources/docs` uses Vite, React 19, `@tanstack/react-start`, and Fumadocs (`fumadocs-core`, `fumadocs-ui`, `fumadocs-mdx`) per `docs/design/27-web-console-ux.md` and `docs/design/34-documentation-support-and-lifecycle.md`. Every dependency must be pinned to an exact version with an MIT or Apache-2.0 license.
- **No third-party requests or tracking.** Built output must contain zero external `<script>`, `<link rel="stylesheet">`, `@import`, or `url()` origins, zero telemetry or analytics, zero `document.cookie` writes, and zero `localStorage` personal data storage. All fonts come from `@grdr/tokens` (`@fontsource/*`). Every link to another origin must carry explicit external link semantics (`rel="noopener noreferrer"` and accessible external indicator).
- **Theme only from tokens.** Never write literal hex/rgb colors, literal pixel spacing, or literal font names in `resources/docs` styles or components. Map Fumadocs CSS variables strictly from `@grdr/tokens/tokens.css` (`html[data-theme="light"]` and `html[data-theme="dark"]`).
- **Strings only from language tokens.** Never hardcode English prose, navigation labels, switcher labels, search placeholders, fallback notices, or product names/URLs in React components or config. Read them from `contracts/interface/strings/` via `@grdr/i18n`, `contracts/interface/brand/brand.toml`, `contracts/interface/strings/locales.toml`, `lifecycle.toml`, and `contracts/limits.toml` (`[docs] max_site_versions`).
- **Logical CSS properties only.** Layout and component stylesheets must never use physical properties (`margin-left`, `padding-right`, `left:`, `right:`, `text-align: left`, `text-align: right`). Use logical properties (`margin-inline-start`, `padding-inline-end`, `inset-inline-start`, `text-align: start`) so RTL (`ar`, `ar-XB`) mirrors cleanly while code blocks stay `dir="ltr"`.
- **MDX component split.** Reuse `@grdr/kit` and `@grdr/ui` components first. Fumadocs defaults kept only where no `@grdr/kit` or `@grdr/ui` equivalent exists:
  - `fumadocs-ui/mdx` `defaultMdxComponents` (`h1`..`h6`, `a`, `ul`, `ol`, `li`, `blockquote`, `hr`, `img`) for base MDX prose elements and headings with anchor links;
  - `fumadocs-ui/components/codeblock` (`CodeBlock`, `Pre`) for build-time highlighted `dir="ltr"` code blocks with copy feedback;
  - `fumadocs-ui/components/tabs` (`Tabs`, `TabsList`, `TabsTrigger`, `TabsContent`) for MDX multi-tab code/command panels;
  - `fumadocs-ui/components/callout` (`Callout`) mapped to `@grdr/tokens` semantic tones;
  - `@grdr/kit` (`ModeBadge`, `VerdictBadge`, `AssuranceBadge`, `Quoted`) and `@grdr/ui` (`Banner`, `Card`, `Button`, `GrdrIcon`, `GuardrailsMark`) for Guardrails domain widgets and notices.

## How to add a page

1. Create a folder or `.mdx` file under `resources/docs/content/` (for example `resources/docs/content/guides/first-rule.mdx`).
2. Add or update `meta.json` in that folder (`{"title": "...", "pages": [...]}`) to control folder display name and ordering; navigation builds automatically from the directory tree without editing code.
3. For an Arabic translation in the same folder, add `first-rule.ar.mdx`. Untranslated pages automatically fall back to English and show the `docs.fallback.notice` banner from `@grdr/i18n`.

## How to add a locale

1. Add the locale definition (`tag`, `direction`, `script`, `native_name`, `tier`) to `contracts/interface/strings/locales.toml` and run `cargo run -p grdr-interface-gen -- --root .`.
2. Add or update translations in `contracts/interface/strings/tr/<locale>/messages.mf2.toml` and re-run `grdr-interface-gen`.
3. `resources/docs` reads the locale registry directly from `locales.toml` and `@grdr/i18n`, so zero locale arrays live in the app. Add translated `<slug>.<locale>.mdx` files under `resources/docs/content/` and verify offline search indexing and RTL/LTR output with `pnpm --dir resources/docs test`.
