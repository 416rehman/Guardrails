# GEMINI.md

Gemini CLI and Antigravity load the repository rules in `AGENTS.md` themselves: Antigravity natively, Gemini CLI through `context.fileName` in `.gemini/settings.json`. At start Gemini CLI loads the context files from the folder it started in up to the repository root (`context.discoveryMaxDirs` is 1, so older versions do not scan every folder below), and it loads a folder's `AGENTS.md` when a tool first reads a file in that folder. This file holds only what is specific to them.

## Gemini and Antigravity specifics
- Hooks: Antigravity runs `.agents/hooks.json` (`.agents/hooks/agy-pre-tool-use.mjs`); Gemini CLI runs the hooks in `.gemini/settings.json`: before `run_shell_command`, `write_file` and `replace` it runs `.agents/hooks/gemini-tool-gate.mjs`, the same branch, push, commit, structure, screenshot, 3-round review (`review-check.mjs`) and skill-gate checks Claude Code runs, and after each turn the context hook. `.agents/README.md` says what each one checks.
- Skills: `.agents/skills`, a link to `.claude/skills` that `node scripts/dev/agent-context.mjs write` creates (the git hooks and `scripts/dev/worktree.mjs create` run it for you).
- In PowerShell commands that call `gh` or `cargo`, always set `$env:GH_REPO = "416rehman/Guardrails"; $env:GH_PROMPT_DISABLED = "1"; $env:CARGO_TERM_COLOR = "never"`.
- Model routing is `.agents/models.toml` `[providers.google]`: `flash` for routine fixes, lookups and `medium` wave reviews, `inherit` for normal implementation, `pro` for foundational pre-ship security and architecture reviews and `trust-core-security` wave audits.
- Map before editing: in Gemini CLI start the read-only `@subsystem-mapper` subagent (`.gemini/agents/subsystem-mapper.md`, read and search tools only) before changing a subsystem you have not mapped; in Antigravity do the `grdr-map-subsystem` pass yourself with view and search tools before your first edit.
- Documentation site changes under `resources/docs/` are gated by `.github/workflows/docs-site.yml` and the `docs` verify area in `scripts/dev/verify-areas.json` (`node scripts/dev/build-pool.mjs verify --cwd <wt>`).
