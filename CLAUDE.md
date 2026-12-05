# CLAUDE.md

@AGENTS.md

## Claude Code notes
- Folder `CLAUDE.md` files only import their sibling `AGENTS.md`, so Claude Code reads the same area rules as the other agents. Write rules in the `AGENTS.md`; `node scripts/dev/agent-context.mjs write` adds a missing import.
- Model routing is `.agents/models.toml` `[providers.anthropic]`: `standard` for implementation and normal wave reviews, `high` for independent pre-ship review of foundational trust-core work and `trust-core-security` wave audits, `fast` for quick lookups.
- Use subagents to parallelise disjoint worktrees only; never let two writers edit the same files at once. Before editing a subsystem you have not mapped, run the read-only `subsystem-mapper` agent and edit with its map.
- Use the LSP tool (definition, references, hover, symbols) from the `grdr-dev` plugin (`.claude/skills/grdr-dev/`) before falling back to Grep for a symbol.
