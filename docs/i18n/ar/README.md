---
id: ar-l10n-status
locale: ar
dir: rtl
stability: alpha
---

# Localization Guide: Arabic (`ar`, RTL)

This directory stores RTL localization documentation and verification rules alongside the Arabic (`ar`, `direction: rtl`) files of the documentation site in `resources/docs`.

## Layout & Script Requirements

- `contracts/interface/strings/locales.toml` declares `ar` with `direction = "rtl"` alongside the default `en-US` (`ltr`); `resources/docs` reads it and keeps no locale list of its own.
- Site chrome (navigation, search, theme and version switchers, fallback notice, home page) is translated in `contracts/interface/strings/tr/ar/messages.mf2.toml` under the `docs.*` language tokens.
- Section titles and descriptions are in `resources/docs/content/<section>/meta.ar.json`; the section order is in `resources/docs/content/meta.ar.json`.
- A page is translated by adding `<page>.ar.mdx` (or `<page>.ar.md`) beside the English page. A page with no Arabic file shows the English page with the `docs.fallback.notice` banner.
- Layout uses CSS logical properties only, and code blocks keep `dir="ltr"` so shell commands and JSON receipts stay readable (`resources/AGENTS.md`).
- Localized UI labels synchronize with `web/packages/i18n/` terminology (`Mode`, `Verdict`, `Assurance level`, `Grant`, `Receipt`, `Finding`, `Incident`).
