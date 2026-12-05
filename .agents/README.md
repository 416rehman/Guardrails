# .agents

Configuration for working on this repository with the Antigravity and Gemini CLI coding agents, plus the model routing every agent shares. Nothing here is part of the Guardrails product.

## Who uses it

Contributors who use Antigravity, Gemini CLI or Codex. Other contributors can ignore it.

## What is here

| Path | What it holds |
| --- | --- |
| `hooks.json` | Antigravity hook groups: `grdr-pre-tool-gate`, `grdr-skill-gate` and `grdr-context-suggest` |
| `hooks/agy-pre-tool-use.mjs` | Runs before Antigravity runs a command or writes a file. It reuses the checks in `.claude/hooks` for branch naming, dev-meta-only direct-to-`main` fast-forward pushes (product pushes to `main` are refused), published-docs hygiene, engineering principles, structure rules (`S1`-`S6`), interface token rules, the visual and security review records, and the committed-screenshot ban on every commit-creating git command (`commit`, auto-committing `merge`, `revert`, `cherry-pick`, `commit-tree`, `am`, and `rebase` with edits) |
| `../.claude/hooks/skill-gate.mjs` | Refuses the first edit of product or interface code until the matching skill (`product-quality-engineering`, `ui-architect`, `grdr-interface` for user-facing wording) has been read from `.claude/skills/` or `.agents/skills/`; the path-to-skill map is `.claude/hooks/skill-gates.json` |
| `../.claude/hooks/context-suggest.mjs` | At the end of the first turn that changed files, asks the agent once per session to propose updates to the nearest `AGENTS.md` for durable rules it learned |
| `models.toml` | Which model tier each kind of agent task uses, so sessions do not hard-code model names |
| `skills` | A link to `.claude/skills`, created by `node scripts/dev/agent-context.mjs write` (the git hooks and `scripts/dev/worktree.mjs create` run it). Antigravity, Gemini CLI and Codex load skills from here. Ignored by git |
| `skills.json` | The older pointer from this folder to `.claude/skills`; `.agents/skills` is what the agents read |

Gemini CLI reads its settings from [`../.gemini/settings.json`](../.gemini/settings.json): the context file names (`AGENTS.md`, `GEMINI.md`) and the `AfterAgent` context hook. Codex reads [`../.codex/hooks.json`](../.codex/hooks.json) in a trusted checkout.

## Use it

```sh
node scripts/dev/agent-context.mjs write
node --test .agents/hooks/*.test.mjs
```

## Related

- [`.claude/`](../.claude/): the equivalent for Claude Code, including the shared skills and hooks.
- [`AGENTS.md`](../AGENTS.md): the rules every setup enforces.
