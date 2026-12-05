---
name: grdr-map-subsystem
description: Map a subsystem read-only before editing it. Use before changing a crate, program, web package or workflow you have not mapped in this session, and when an issue spans several folders.
license: Apache-2.0
metadata:
  version: "2"
  owner: agent-kit
---

# Map a subsystem before you edit it

Editing from a few grep hits misses callers, invariants and tests. Spend one read-only pass building a map, keep the map in context, then edit.

## Run the mapping pass

Give the pass the folder or feature and the change you plan. It reads; it never edits.

| Agent | How |
| --- | --- |
| Claude Code, when you can start agents | The `subsystem-mapper` agent (Agent tool) |
| Claude Code subagent without the Agent tool (implementers) | Do the pass yourself with Read, Grep, Glob and LSP only, before your first edit; if your prompt already carries a map, use it |
| Codex | `codex exec --ephemeral -c features.hooks=false -c notify=[] -c model_reasoning_effort="medium" --sandbox read-only -C <wt> "<prompt below>"` |
| Gemini CLI | The `subsystem-mapper` subagent in `.gemini/agents/` (read and search tools only): `@subsystem-mapper <prompt below>` |
| Antigravity | Do the pass yourself with view and search tools only, before your first edit |

Prompt: "Map `<folder or feature>` of this repository read-only for this planned change: `<change>`. Follow `.claude/skills/grdr-map-subsystem/SKILL.md` and return its map format."

An orchestrator that maps and then hands the edit to an implementer pastes the map into the implementer's prompt: a subagent never sees its parent's context.

## How to map

1. Read the nearest `AGENTS.md` files from the folder up to the root: they hold the area's rules and invariants.
2. Find the entry points: public functions, binaries, routes, hook handlers or exported components. In Claude Code use the LSP tool (document symbols, definitions); elsewhere use an anchored search such as `rg -nw '(fn|struct|enum|trait|type|impl|const|function|class|interface) <Name>'`.
3. Follow the data: who calls the entry points (LSP references or call hierarchy, else `rg -nw <Name>`), what they call, and where the data crosses a crate, process or trust boundary (`security/trust-core.paths`, `contracts/architecture.toml`).
4. Find the tests that cover it, and the gates `build-pool verify` runs for the area: its entry in `scripts/dev/verify-areas.json` (the folder's `AGENTS.md` lists only manual extras such as browser tests).
5. Note what the planned change could break.

## Map format

- **Scope**: the folders and files covered.
- **Entry points**: `path:line` and one line each.
- **Key types and traits**: `path:line` and their role.
- **Data flow**: a few numbered steps from input to output, naming boundaries crossed.
- **Invariants and rules**: from the `AGENTS.md` files, contracts and code, each with a citation.
- **Tests and commands**: the test files and the scoped commands to run.
- **Risks for the planned change**: callers, invariants or tests it could break, and anything you could not determine.

Keep it under about 60 lines. Cite, do not paste code.
