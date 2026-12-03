---
name: grdr-visual-audit
description: Batched UI/UX Visual Design Audit workflow and screenshot hygiene rules across Web and Desktop UI.
---

# Guardrails Visual UI/UX Designer Audit (Batched Wave Mode)

> Applies strictly to UI-changing PRs (`web/`, `desktop/grdr-desktop/`, `crates/grdr-ui-model/`, `contracts/interface/brand/`). Screenshot capture and PR attachment MUST NOT be used on non-UI PRs.

## Per-PR UI Delivery (Deterministic + Real Screenshots)
1. Follow `ui-architect` and `signs-of-ai-design` before editing UI code (`design-check.mjs` + `structure-check.mjs` enforce tokens, Astryx primitives via `@grdr/ui`, logical CSS, zero plaintext entity IDs/semicolons/em dashes in UI copy).
2. Capture local gitignored screenshots (never commit PNGs under `web/screenshots/` or `desktop/screenshots/`; hooks reject staged PNGs):
   - Desktop (`--scene <name> --size 1280x820 --snap desktop/screenshots/desktop-<name>.png`)
   - Web Console & Operator at Desktop (`1440x900@2x`) and Mobile (`390x844@2x`, `*-mobile.png`) into `web/screenshots/*.png`
3. Pass screenshot paths directly to `node scripts/dev/ship.mjs --screenshots <p1,p2>` so screenshots attach cleanly to the PR comment.

## Batched UI/UX Wave Audit (`ui-visual-sweep`)
1. Run `node scripts/dev/batch-audit.mjs plan --write` (or `run-codex`) asynchronously across each wave of merged PRs.
2. Inspect `<stateDir>/batch-audit/<waveId>/ui-visual-sweep.diff` and screenshots across Web Desktop, Web Mobile, and Native Desktop in one holistic pass:
   - 6 Platform Personality Pillars (`signs-of-ai-design`), contrast, truncation/overflow, responsive mobile layout, canonical `@grdr/ui` controls, clickable `EntityLink`s, and net-new product/design-doc opportunities.
3. File `blocker`/`major` visual regressions or accepted design improvements as focused fast-ship issues, then advance the watermark with `node scripts/dev/batch-audit.mjs mark`.
