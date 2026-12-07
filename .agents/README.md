# .agents

Configuration for working on this repository with the Antigravity and Gemini CLI coding agents, plus the model routing every agent shares. Nothing here is part of the Guardrails product.

## Who uses it

Contributors who use Antigravity, Gemini CLI or Codex. Other contributors can ignore it.

## What is here

| Path | What it holds |
| --- | --- |
| `hooks.json` | Antigravity hook groups: `grdr-pre-tool-gate`, `grdr-skill-gate` and `grdr-context-suggest` |
| `hooks/agy-pre-tool-use.mjs` | Runs before Antigravity runs a command or writes a file. It reuses the checks in `.claude/hooks` for branch naming, dev-meta-only direct-to-`main` fast-forward pushes (product pushes to `main` are refused), published-docs hygiene, engineering principles, structure rules (`S1`-`S6`), interface token rules, the 3-round review reconsider gate (`review-check.mjs`), the visual and security review records, and the committed-screenshot ban on every commit-creating git command (`commit`, auto-committing `merge`, `revert`, `cherry-pick`, `commit-tree`, `am`, and `rebase` with edits) |
| `hooks/gemini-tool-gate.mjs`, `hooks/gemini-tools.json` | Gemini CLI's `BeforeTool` and `AfterTool` hook. It maps Gemini's tool payload onto the Claude Code shape (the map is data in `gemini-tools.json`) and runs the checks Claude Code runs: the shell rules of `.claude/hooks/pre-tool-use.mjs` (branch, push, commit, structure, screenshot ban, 3-round review gate; fail closed), the structure and 3-round review rules on `write_file` and `replace`, and the skill gate, which refuses the first gated edit once with the skills to read |
| `../.claude/hooks/review-check.mjs`, `../.claude/hooks/review-rules.json` | Tracks per-branch review rounds (`grdr-review-rounds.json`), scopes round 2+ diffs to newly modified code (`--scope`), records verdicts (`--record`), and blocks edits/commits/pushes/`gh pr ready` after 3 failed rounds until `--reconsider --reason "..."` is recorded |
| `../.claude/hooks/skill-gate.mjs` | Refuses the first edit of product or interface code until the matching skill (`product-quality-engineering`, `ui-architect`, `grdr-interface` for user-facing wording) has been read from `.claude/skills/` or `.agents/skills/`; the path-to-skill map is `.claude/hooks/skill-gates.json` |
| `../.claude/hooks/context-suggest.mjs` | At the end of the first turn that changed files, asks the agent to propose updates to the nearest `AGENTS.md` for durable rules it learned; it asks again only after enough new files change, up to a per-session cap (`context-suggest.json`) |
| `engineering-principles.md` | The full engineering principles the root `AGENTS.md` summarises |
| `models.toml` | Which model tier each kind of agent task uses, so sessions do not hard-code model names |
| `skills` | A link to `.claude/skills`, created by `node scripts/dev/agent-context.mjs write` (the git hooks and `scripts/dev/worktree.mjs create` run it). Antigravity, Gemini CLI and Codex load skills from here. Ignored by git |
| `skills.json` | The older pointer from this folder to `.claude/skills`; `.agents/skills` is what the agents read |

Gemini CLI reads its settings from [`../.gemini/settings.json`](../.gemini/settings.json): the context file names (`AGENTS.md`, `GEMINI.md`) with `discoveryMaxDirs` 1 so a session loads only the root rules up front, the `BeforeTool` and `AfterTool` tool gate, and the `AfterAgent` context hook. Its read-only mapping subagent is [`../.gemini/agents/subsystem-mapper.md`](../.gemini/agents/subsystem-mapper.md). Codex reads [`../.codex/hooks.json`](../.codex/hooks.json) in a trusted checkout; it holds only the context hook, so the commit githooks are the checks that bind Codex.

## Use it

```sh
node scripts/dev/agent-context.mjs write
node --test .agents/hooks/*.test.mjs
```

## Related

- [`.claude/`](../.claude/): the equivalent for Claude Code, including the shared skills and hooks.
- [`AGENTS.md`](../AGENTS.md): the rules every setup enforces.
