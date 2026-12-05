# grdr-dev

The Claude Code plugin for working on this repository. It is not part of the Guardrails product.

## What it adds

| Part | File | What it gives Claude Code |
| --- | --- | --- |
| rust-analyzer | `.lsp.json`, `scripts/rust-analyzer.mjs` | The LSP tool for `.rs` files: go to definition, find references, hover types, symbols, call hierarchy, and diagnostics after each edit. Covers the root workspace and `desktop/grdr-desktop`, with its own target folder so it does not fight the build pool. The launcher adds the `rust-analyzer` component to the toolchain `rust-toolchain.toml` pins the first time it is missing |
| typescript-language-server | `.lsp.json` | The same for TypeScript and JavaScript, rooted at `web/` |
| Playwright MCP | `.mcp.json` | The browser tools (`mcp__plugin_grdr-dev_playwright__*`) the `eval-ux`, `eval-a11y`, `eval-acceptance` and `impl-web` agents drive |

The npm servers are pinned with every transitive dependency in `package.json` and `pnpm-lock.yaml`. `scripts/pinned-tool.mjs` installs them once with `pnpm install --frozen-lockfile --ignore-scripts` into the plugin data folder (`CLAUDE_PLUGIN_DATA`, else `~/.cache/grdr-dev`), in a folder named after the lockfile's hash, and starts them from there with no network. To change a version, edit `package.json` and run `pnpm install --lockfile-only` in this folder.

Skills, agents and hooks are not in the plugin: they already arrive with the checkout as project files (`.claude/skills/`, `.claude/agents/`, `.claude/settings.json`), and a plugin copy would list every skill twice or run every hook twice.

## How it loads

A plugin folder under the project's `.claude/skills/` loads in place as `grdr-dev@skills-dir` with no install step, once you accept the workspace trust prompt and start Claude Code from the repository root. `.claude/settings.json` switches it on (`enabledPlugins`). Claude Code asks once before it starts the Playwright MCP server.

If your organisation's managed settings block plugins from `.claude/skills/`, this folder is also a one-plugin marketplace:

```sh
claude plugin marketplace add ./.claude/skills/grdr-dev
claude plugin install grdr-dev@grdr --scope project
```

## What it needs

- `pnpm` on `PATH` (the repository's package manager) for the first start of the npm servers.
- `rustup` on `PATH`; the first start of rust-analyzer downloads the component, so allow it up to the two-minute start timeout.

`/plugin` shows any server that failed to start on its Errors tab; the launchers explain the failure on stderr.

## Check it

```sh
claude plugin validate .claude/skills/grdr-dev --strict
```

Turn it off on one machine with `"grdr-dev@skills-dir": false` under `enabledPlugins` in `.claude/settings.local.json`.
