# .claude

Configuration for working on this repository with Claude Code, Anthropic's coding agent. Nothing here is part of the Guardrails product and nothing is installed on a customer machine.

## Who uses it

Contributors who use Claude Code. Other contributors can ignore it.

## What is here

| Path | What it holds |
| --- | --- |
| `settings.json` | Shared Claude Code settings: permissions and the hooks below |
| `agents/` | Role descriptions for the helper agents: implementers, reviewers, product and area leads |
| `skills/` | Written procedures for recurring jobs, such as working an issue, fixing a bug, adding a pack or an adapter, and running the verification gates |
| `hooks/` | Node scripts that run before a command or file write and refuse changes that break a repository rule, such as branch names, structure rules, documentation wording and the security and visual review records |
| `risk-tiers.toml` | Which kinds of change need how many independent reviews |

## Use it

The hooks have their own tests:

```sh
node --test .claude/hooks/branch-check.test.mjs .claude/hooks/ci-stop.test.mjs .claude/hooks/docs-check.test.mjs .claude/hooks/screenshot-ban.test.mjs .claude/hooks/structure-check.test.mjs .claude/hooks/visual-audit-check.test.mjs .claude/hooks/security-audit-check.test.mjs
```

The rules the hooks enforce are written in [`AGENTS.md`](../AGENTS.md) and [`CONTRIBUTING.md`](../CONTRIBUTING.md).

## Related

- [`.agents/`](../.agents/): the matching setup for another agent tool.
