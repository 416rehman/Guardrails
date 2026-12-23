# .claude/hooks

Hooks and commit gates shared by every agent. Rule data lives beside the code (`branch-rules.json`, `review-rules.json`, `skill-gates.json`, `ci-rules.json`, `context-suggest.json`): change the data before the code.

## Rules
- Edit a live hook atomically: write the whole file in one replacement, or write a copy, `node --check` it, then move it into place, so a PreToolUse hook never fails mid-edit. The same applies to `.agents/hooks/`.
- A change to a hook, skill, rule or agent workflow covers every agent in the same commit: Claude Code (`.claude/settings.json`, `CLAUDE.md`), Gemini CLI (`.gemini/settings.json`, which runs `.agents/hooks/gemini-tool-gate.mjs` with the tool map in `.agents/hooks/gemini-tools.json`, and `GEMINI.md`), Antigravity (`.agents/hooks.json`, `GEMINI.md`) and Codex (`.codex/hooks.json`, `CODEX.md`). Codex gets no PreToolUse gate (automated lanes run with hooks off), so a rule Codex must follow is also written in an `AGENTS.md`; commit-time rules live in `githooks/` so they bind every agent.
- `docs-check.mjs` enforces the published-path rules (covering `resources/` and `docs/{product,runbooks,training}`) using the shared rules contract in `contracts/interface/docs-rules.json`.
- `docs-check.mjs`, `structure-check.mjs`, `review-check.mjs`, `branch-check.mjs`, the ARCH-009 brand-literal scan (`scripts/brand-literals.mjs`, exceptions in `contracts/brand-literals-allow.toml`) and the committed-screenshot ban are enforced on every commit-creating git command (`commit`, auto-committing `merge`, `revert`, `cherry-pick`, `commit-tree`, `am`, and `rebase` with edits) through the git hooks in `githooks/` (`pre-commit`, `commit-msg`, `pre-merge-commit`, `prepare-commit-msg`, `pre-applypatch`, `applypatch-msg`, `post-rewrite`). Install them in a clone or worktree with `node .claude/hooks/install-githooks.mjs`.
- `review-check.mjs` and `review-rules.json` track per-branch review rounds in `<gitDir>/grdr-review-rounds.json`: use `--scope` on round 2+ to isolate newly modified code (`<lastReviewedSha>..HEAD`), `--record --verdict <pass|fail>` after each review, and `--reconsider --reason "<new approach>"` to unlock edits/commits/pushes after 3 failed rounds.
- The commit gate also holds every folder `CLAUDE.md` to the single `@AGENTS.md` import, and the dev-meta push check refuses one that holds more; `branch-rules.json` `dev_meta_trust_core_exclusions` keeps a folder `AGENTS.md` under `security/trust-core.paths` off the fast lane.
- Advisory hooks (`skill-gate.mjs`, `context-suggest.mjs`) fail open: an error in them must never block work. `context-suggest.json` sets when the end-of-turn hook asks again (`rearmAfterNewFiles`, `maxAsksPerSession`) and where it stays quiet (`skipWhenEnv`).

## Test
`node scripts/dev/build-pool.mjs verify --cwd <wt> --plan` prints the hook suites the gate runs for your diff (`scripts/dev/verify-areas.json` `hooks`). While iterating on one hook: `node --test .claude/hooks/<name>.test.mjs`.
