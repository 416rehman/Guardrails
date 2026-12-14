# CODEX.md

Codex loads `AGENTS.md` from the repository root down to its working directory when a session starts, but never this file: read it at the start of a session. A folder's `AGENTS.md` below the directory you started in is not loaded, so read the nearest one before editing a folder.

## Codex CLI specifics
- Reasoning effort overrides (always set explicitly when invoking `codex exec`):
  - Mechanical fixes, merge conflict resolution, and trivial docs/pins: `-c model_reasoning_effort="low"`
  - Standard feature implementation, bug fixes, `architecture-review`, and `ui-visual-sweep` wave buckets: `-c model_reasoning_effort="medium"`
  - `trust-core-security` wave audits and foundational Phase 1 / Phase 2 independent reviews: `-c model_reasoning_effort="high"`
- Skills are under `.agents/skills`, a link to `.claude/skills` that `node scripts/dev/agent-context.mjs write` creates.
- No PreToolUse gate binds Codex: automated lanes run with hooks off and `.codex/hooks.json` holds only the context hook. The commit githooks (`.claude/hooks/githooks/`) are the checks that bind Codex, including the 3-round reconsider gate in `review-check.mjs`. The docs site under `resources/docs/` is gated by `.github/workflows/docs-site.yml` and the `docs` area in `scripts/dev/verify-areas.json` (`node scripts/dev/build-pool.mjs verify --cwd <wt>`). Follow the `AGENTS.md` rules yourself (`.claude/hooks/review-rules.json`: reconsider after 3 failed rounds, focus subsequent reviews on newly modified code via `node .claude/hooks/review-check.mjs --scope`, and flag/fix similar bugs together), and read the skills named in "Required skills" before designing or editing product, interface or user-facing text; `.claude/hooks/skill-gates.json` lists which paths need which skill.
- Map before editing: `codex exec --ephemeral -c features.hooks=false -c notify=[] -c model_reasoning_effort="medium" --sandbox read-only -C <wt> "<prompt from the grdr-map-subsystem skill>"`, then edit with the map in context.
- Interactive sessions in a trusted checkout run `.codex/hooks.json` (the end-of-turn context suggestion; it finds the hook from the git root, so it works from any folder); `/hooks` reviews and trusts it.
- Always pass `--ephemeral -c features.hooks=false -c notify=[]` plus disabled unused GUI/3D MCP servers in automated Codex lanes, and never touch `.git/` internals.
