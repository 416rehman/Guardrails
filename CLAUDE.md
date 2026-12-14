# CLAUDE.md

@AGENTS.md

## Claude Code notes
- Folder `CLAUDE.md` files only import their sibling `AGENTS.md`, so Claude Code reads the same area rules as the other agents. Write rules in the `AGENTS.md`; `node scripts/dev/agent-context.mjs write` adds a missing import, and the commit gate refuses a folder `CLAUDE.md` that holds anything else.
- Model routing is `.agents/models.toml` `[providers.anthropic]`: `standard` for implementation and normal wave reviews, `high` for independent pre-ship review of foundational trust-core work and `trust-core-security` wave audits, `fast` for quick lookups. `.claude/settings.json` leaves Haiku out of `availableModels` and points the `haiku` alias at `standard`, so `fast` work runs on `standard` in Claude Code.
- Use subagents to parallelise disjoint worktrees only; never let two writers edit the same files at once. Before editing a subsystem you have not mapped, start the read-only `subsystem-mapper` agent and edit with its map; when you hand the edit to an implementer, paste the map into its prompt. Implementers cannot start agents, so they map themselves (`grdr-start-item`).
- Use the LSP tool (definition, references, hover, symbols) from the `grdr-dev` plugin (`.claude/skills/grdr-dev/`) before falling back to Grep for a symbol.
- Skills with `paths` are offered only after you touch a matching file; for issue-kind skills, see "Issue-kind skills" in `grdr-work-issue`.
- Review gates: `review-check.mjs` runs in Claude Code `PreToolUse` (`Bash|PowerShell` and `Edit|Write|MultiEdit`) plus `githooks/pre-commit` to enforce the 3-round reconsider gate; use `node .claude/hooks/review-check.mjs --scope` and `--record` for delta-only follow-up reviews and bug grouping per `.claude/hooks/review-rules.json`.
- Documentation site changes under `resources/docs/` are gated by `.github/workflows/docs-site.yml` and the `docs` verify area in `scripts/dev/verify-areas.json` (`node scripts/dev/build-pool.mjs verify --cwd <wt>`).
- The end-of-turn context hook stays quiet in SDK and `claude -p` runs (`CLAUDE_CODE_ENTRYPOINT` starting `sdk`).
