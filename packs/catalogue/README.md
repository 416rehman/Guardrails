# catalogue

The list of AI agents Guardrails knows about, written as data. Each agent is described once, in one file, and everything else that names agents comes from that file: discovery, hook installation, the hook program's answer format, the folders every Mode protects, the program names the SIEM exports match, macOS containment, the console and desktop icons, and the support tier. Support for a new agent is one new file here.

## What it contains

- `agents/<id>.yaml`: one file per agent. Each gives the id and aliases, name, vendor, `kind` (`cli`, `ide-extension`, `desktop`, `browser`, `local-runtime`, `cloud`, `saas` or `llm-client`; any other value is refused), support tier (`tier1` or `tier2`), icon, macOS sandbox choice, the surfaces it runs on (CLI, IDE extension and so on), the action classes it can declare, how Guardrails controls it (`hook-shim`, `mcp-broker` or `provider-proxy`), the `enforcement_routes` it really has (`hook`, `plugin`, `acp`, `mcp-broker`, `proxy`, `sandbox-wrap` or `sensor`; never empty, and `hook` only when `hook.supported` is true), where to find it (program names, npm and PyPI packages, VS Code extensions, JetBrains plugins, macOS bundle ids, browser extension ids, native messaging hosts, settings folders, model configuration files), per-host attribution scope (`per-action` or `instance-level` by operating system for shared hosts), and its hook: where it is installed and, through `response_format`, `modify_field`, `default_event` and the hints, how its hook call is read and answered. An agent with a native hook but no `response_format` is refused by `grdr hook install` rather than answered in another agent's format. `install_layout` says where the agent loads its hook from: `json-file` (the default, entries merged into one JSON hooks file), `per-event-executable` (one executable per event in a folder, as Cline loads them) or `plugin-module` (one plugin script, as opencode loads it); the last two name the script they write in `script`. `block_signal` says how the agent learns an action is blocked: `exit-code` (the default, exit status 2) or `reply` (the reply alone, as Claude Code and Cline read it; rejected on `plugin-module` layouts because plugins throw on non-zero exit). An agent whose hook is not yet proved against its own harness is declared `supported: false`, which is the case for Kiro, Roo Code, Amazon Q and Pi. 42 agents are described: coding agents (Aider, Amazon Q, Amp, Antigravity, Auggie, Claude Code, Cline, Codex, Continue, Crush, Cursor, Devin Local, Factory Droid, Gemini CLI, GitHub Copilot, goose, Hermes, JetBrains AI Assistant, Junie, Kilo Code, Kiro, OpenClaw, OpenCode, OpenHands, Pi, Qwen Code, Roo Code, Stagehand, SWE-agent, Tabnine, Trae, VS Code Copilot Agent, Warp, Windsurf and Zed AI), desktop assistants (Claude Desktop, ChatGPT Desktop), local runtimes (Ollama, LM Studio) and browser agents (Claude in Chrome, ChatGPT Atlas, Comet). Entries without a proof host stay at catalogue tier B, and only a verified control point is listed in `enforcement_routes`, so a hookless agent never claims `hook`.
- `hook-scripts/`: the scripts the `per-event-executable` and `plugin-module` layouts write. Each script carries the `grdr-managed-hook` ownership marker. `{argv_shell}` stands for the POSIX-shell-quoted hook argv, `{argv_json}` for the same command as a JSON array of arguments so a plugin can start it without a shell, `{event_json}` for the JSON-encoded declared event name, and `{timeout_ms}` for the defensive `spawnSync` timeout in milliseconds.
- Artifact routes: `routes.artifacts` lists where an agent keeps `skills`, `plugins`, `rules`, `commands` and `subagents`. A route is a bare path (read as the usual layout for its section) or `{path, mode}`. The modes are `skill-dirs` (each folder holding a `SKILL.md`), `plugin-dirs` (each folder), `files` with an `extension` (each file with that extension) and `file` (the path is the artifact). A `rules` route always names its mode, because a rules path can be one file or a folder.
- `hook-classification.yaml`: the agent-agnostic rules that sort a hook call's tool and event names into action classes, and `fields`, the payload keys that name each fact (a key may name only one, and no agent's session key may name another fact).
- `model-endpoints.yaml`: the environment variables that set an agent's model base URL, and the prefix of decoy credentials.
- `attribution-hops.yaml`: helper programs (container runtimes and similar) that sit between an agent and what it runs, used to keep an action attributed to the right agent.

## Use it

```sh
cargo run -p grdr -- scan
cargo test -p grdr-agents --locked
```

To add an agent, follow [Adding an agent manifest](../../docs/extending/adding-an-agent-manifest.md). Every list that names agents is generated from these files: the agent control paths ([`agents/lists/agent-control-files.yaml`](../agents/lists/agent-control-files.yaml)), the L0 agent images ([`lists/l0-agent-images.yaml`](../lists/l0-agent-images.yaml)) and the `packs/l0/` exports, the fast-floor tables, the launcher and macOS sensor tables and the agent support list. After changing an agent, regenerate them all with one command; CI fails when a checked-in copy is stale:

```sh
cargo run -p grdr-interface-gen
cargo run -p grdr-interface-gen -- --check
```

## Related

- [`grdr-agents`](../../crates/grdr-agents/): reads the catalogue and writes the derived lists.
- [`grdr-hook`](../../programs/grdr-hook/): compiles the hook formats in at build time.
