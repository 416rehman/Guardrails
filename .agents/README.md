# .agents

Configuration for working on this repository with the Antigravity coding agent. Nothing here is part of the Guardrails product.

## Who uses it

Contributors who use that agent. Other contributors can ignore it.

## What is here

| Path | What it holds |
| --- | --- |
| `hooks.json` | Registers a check that runs before the agent runs a command or writes a file |
| `../.claude/hooks/skill-gate.mjs` | Refuses the first edit of product or interface code until the matching skill (`product-quality-engineering`, `ui-architect`, `grdr-interface` for user-facing wording) has been read; the path-to-skill map is `.claude/hooks/skill-gates.json` |
| `hooks/agy-pre-tool-use.mjs` | The check itself. It reuses the checks in `.claude/hooks` for branch and pull request rules, interface rules, the visual and security review records, and code structure rules |
| `models.toml` | Which model tier each kind of agent task uses, so sessions do not hard-code model names |
| `skills.json` | The list of procedures (skills) this agent can load from `.claude/skills/` |

## Use it

```sh
node --test .agents/hooks/agy-pre-tool-use.test.mjs
```

## Related

- [`.claude/`](../.claude/): the equivalent for Claude Code, including the shared skills.
- [`AGENTS.md`](../AGENTS.md): the rules both setups enforce.
