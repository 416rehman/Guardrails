# CLAUDE.md

@AGENTS.md

## Claude Code notes
- **Dev-meta fast lane:** Pure `.agents/**`, `.claude/**`, `scripts/dev/**`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `CODEX.md` changes require no GitHub issue and can be verified locally, committed on `main`, and fast-forward pushed straight to `origin main`.
- **Atomic live-hook edits & worktree sweep:** Edit live `.agents/hooks/*` and `.claude/hooks/*` atomically (single replacement or `node --check` on a copy) so PreToolUse hooks never break mid-edit; on startup/resume inspect `git worktree list` and `GRDR_WT_ROOT` first to batch-finish incomplete bottom-up worktrees (skipping active agent worktrees).
- Follow the `<10 min` fast-ship workflow in `AGENTS.md`: create worktrees via `node scripts/dev/worktree.mjs create`, verify touched crates via `node scripts/dev/build-pool.mjs verify --cwd <wt>`, and ship via `node scripts/dev/ship.mjs` while `node scripts/dev/merge-queue.mjs --watch --include-open` lands green PRs asynchronously.
- `.claude/settings.json` allows `CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS=16` and deterministic PreToolUse checks (`docs-check.mjs`, `structure-check.mjs`); run security/architecture/UI reviews asynchronously across merged waves with `node scripts/dev/batch-audit.mjs` rather than blocking every PR.
- Model routing: `claude-sonnet-5-5` for standard implementation and normal wave reviews, `claude-haiku-4-5` for fast tasks, `claude-opus-5-5` for `trust-core-security` wave audits.
- **Bottom-up foundations & realm separation:** Never implement upper-layer features while Layer 0/1 foundation issues remain unmerged; use `claude-opus-5-5` for independent pre-ship review of foundational trust-core work, and keep Operator BIOS (`opr_` / `Grdr::Operator`) strictly separated from Customer Console Admin (`org_` / `acc_` / `Grdr::Console`).
- Commit with a single-line Conventional Commit message (`git commit -m '<subject>'`) with no attribution trailers.
- Use subagents when parallelizing disjoint worktrees; never have two writers edit the same files concurrently.
