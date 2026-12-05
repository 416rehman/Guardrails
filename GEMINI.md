# GEMINI.md

Gemini CLI and Antigravity load the repository rules in `AGENTS.md` themselves: Antigravity natively, Gemini CLI through `context.fileName` in `.gemini/settings.json`, which also loads a folder's `AGENTS.md` when a tool first touches that folder. This file holds only what is specific to them.

## Gemini and Antigravity specifics
- Hooks: Antigravity runs `.agents/hooks.json`, Gemini CLI runs the hooks in `.gemini/settings.json`; `.agents/README.md` says what each one checks.
- Skills: `.agents/skills`, a link to `.claude/skills` that `node scripts/dev/agent-context.mjs write` creates (the git hooks and `scripts/dev/worktree.mjs create` run it for you).
- In PowerShell commands that call `gh` or `cargo`, always set `$env:GH_REPO = "416rehman/Guardrails"; $env:GH_PROMPT_DISABLED = "1"; $env:CARGO_TERM_COLOR = "never"`.
- Model routing is `.agents/models.toml` `[providers.google]`: `flash` for routine fixes, lookups and `medium` wave reviews, `inherit` for normal implementation, `pro` for foundational pre-ship security and architecture reviews and `trust-core-security` wave audits.
- Map before editing: run a read-only subagent with the `grdr-map-subsystem` skill before changing a subsystem you have not mapped.
