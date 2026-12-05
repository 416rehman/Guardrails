# .claude

Configuration for working on this repository with Claude Code, Anthropic's coding agent. Nothing here is part of the Guardrails product and nothing is installed on a customer machine.

## Who uses it

Contributors who use Claude Code. The skills and hooks are shared with Codex, Gemini CLI and Antigravity through `.agents/`.

## What is here

| Path | What it holds |
| --- | --- |
| `settings.json` | Shared Claude Code settings: permissions, the hooks below, and the `grdr-dev` plugin switched on |
| `agents/` | Role descriptions for the helper agents: implementers, reviewers, product and area leads, and the read-only `subsystem-mapper` |
| `skills/` | Written procedures for recurring jobs, such as working an issue, fixing a bug, adding a pack or an adapter, and running the verification gates. Specialised skills carry a `paths` list and load only once Claude works on a matching file |
| `skills/grdr-dev/` | The `grdr-dev` plugin: language servers (rust-analyzer, typescript-language-server) and the Playwright MCP server the browser-testing agents use. It loads from the checkout with no install step; see its README |
| `hooks/` | Node scripts that run before a command or file write and refuse changes that break a repository rule (branch names, structure rules, documentation wording, committed screenshots, the security and visual review records), the skill gate, the once-per-session context suggestion, and the repository git hooks under `hooks/githooks/`. `hooks/AGENTS.md` has the rules for changing them |
| `risk-tiers.toml` | Which kinds of change need how many independent reviews |

Area rules live in `AGENTS.md` files next to the code; the `CLAUDE.md` beside each one only imports it, so every agent reads the same text.

## Use it

Install the repository git hooks in a clone or worktree (sets `core.hooksPath` to `.claude/hooks/githooks` and links `.agents/skills`):

```sh
node .claude/hooks/install-githooks.mjs
```

Check the hooks and the context files:

```sh
node --test .claude/hooks/*.test.mjs .agents/hooks/*.test.mjs
node scripts/dev/agent-context.mjs check
```

The rules the hooks enforce are written in [`AGENTS.md`](../AGENTS.md) and [`CONTRIBUTING.md`](../CONTRIBUTING.md).

## Related

- [`.agents/`](../.agents/): the matching setup for Antigravity, Gemini CLI and Codex.
