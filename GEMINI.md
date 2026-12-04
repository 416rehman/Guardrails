# GEMINI.md

@[AGENTS.md](AGENTS.md)

## Gemini and Antigravity specifics
- Follow the `<10 min` fast-ship workflow in `AGENTS.md`: use `node scripts/dev/worktree.mjs`, `node scripts/dev/build-pool.mjs verify`, `node scripts/dev/ship.mjs`, and `node scripts/dev/merge-queue.mjs --watch --include-open` so coding agents never stall on slow HDD builds, serial CI polling, or synchronous per-MR judge loops.
- `.agents/hooks.json` runs `agy-pre-tool-use.mjs` for deterministic branch naming, dev-meta-only direct-to-`main` fast-forward pushes (blocking product pushes to `main`), published-docs hygiene, engineering principles, structure checks (`S1`-`S6`), UI token rules, and banning committed PNG screenshots across all commit-creating git commands (`commit`, auto-committing `merge`, `revert`, `cherry-pick`, `commit-tree`, `am`, and `rebase` with edits), backed by `.claude/hooks/githooks/` (`node .claude/hooks/install-githooks.mjs`). Run LLM audits asynchronously across merged waves via `node scripts/dev/batch-audit.mjs`.
- Always set `$env:GH_REPO = "416rehman/Guardrails"; $env:GH_PROMPT_DISABLED = "1"; $env:CARGO_TERM_COLOR = "never"` in PowerShell commands interacting with `gh` or `cargo`.
- Model routing: use `flash` for routine fixes/lookups and `medium` wave reviews, `inherit` for normal implementation, and `pro` for foundational pre-ship security/architecture reviews and `trust-core-security` wave audits.
- **Bottom-up foundations & realm separation:** Always drain Layer 0/1 foundations with two-phase research and adversarial review before upper-layer features, keeping Operator BIOS (`opr_` / `Grdr::Operator`) strictly isolated from Customer Console Admin (`org_` / `acc_` / `Grdr::Console`).
- **Atomic live-hook edits & worktree sweep:** Edit live `.agents/hooks/*` and `.claude/hooks/*` atomically so hooks never fail mid-edit, and on startup or resume inspect `git worktree list` / `GRDR_WT_ROOT` first to batch-finish incomplete bottom-up worktrees (excluding worktrees held by active agents).
- For UI-changing PRs (`web/`, `desktop/grdr-desktop/`, `crates/grdr-ui-model/`, `contracts/interface/brand/`), follow `ui-architect` and `signs-of-ai-design`, capture real desktop and `*-mobile.png` screenshots locally (never committed), and pass them to `scripts/dev/ship.mjs --screenshots ...`. Never attach synthetic screenshots to non-UI PRs.
