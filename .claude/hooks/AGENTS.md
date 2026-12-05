# .claude/hooks

Hooks and commit gates shared by every agent. Rule data lives beside the code (`branch-rules.json`, `skill-gates.json`, `ci-rules.json`, `context-suggest.json`): change the data before the code.

## Rules
- Edit a live hook atomically: write the whole file in one replacement, or write a copy, `node --check` it, then move it into place, so a PreToolUse hook never fails mid-edit. The same applies to `.agents/hooks/`.
- A change to a hook, skill, rule or agent workflow covers every agent in the same commit: Claude Code (`.claude/settings.json`, `CLAUDE.md`), Gemini CLI (`.gemini/settings.json`, `GEMINI.md`), Antigravity (`.agents/hooks.json`, `GEMINI.md`) and Codex (`.codex/hooks.json`, `CODEX.md`). Automated Codex lanes run with hooks off, so a rule Codex must follow is also written in an `AGENTS.md`; commit-time rules live in `githooks/` so they bind every agent.
- `docs-check.mjs`, `structure-check.mjs`, `branch-check.mjs` and the committed-screenshot ban are enforced on every commit-creating git command (`commit`, auto-committing `merge`, `revert`, `cherry-pick`, `commit-tree`, `am`, and `rebase` with edits) through the git hooks in `githooks/` (`pre-commit`, `commit-msg`, `pre-merge-commit`, `prepare-commit-msg`, `pre-applypatch`, `applypatch-msg`, `post-rewrite`). Install them in a clone or worktree with `node .claude/hooks/install-githooks.mjs`.
- Advisory hooks (`skill-gate.mjs`, `context-suggest.mjs`) fail open: an error in them must never block work.

## Test
- One hook: `node --test .claude/hooks/<name>.test.mjs`.
- All hooks: `node --test .claude/hooks/*.test.mjs .agents/hooks/*.test.mjs`.
