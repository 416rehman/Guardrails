# Adding an Agent Harness Manifest

Each AI coding agent, CLI harness and MCP client is one file, `packs/catalogue/agents/<id>.yaml`, loaded by `crates/grdr-agents`. Nothing else names the agent: its hook format, protected folders, SIEM image names, macOS containment, icon and support tier are all read from that file.

## Steps

1. Inspect [crates/grdr-agents/src/catalogue.rs](../../crates/grdr-agents/src/catalogue.rs) and existing harness manifests to confirm field schema.
2. Add `packs/catalogue/agents/<id>.yaml` with its `kind` (`cli`, `ide-extension`, `desktop`, `browser`, `local-runtime`, `cloud`, `saas` or `llm-client`), its `enforcement_routes` (from `hook`, `plugin`, `acp`, `mcp-broker`, `proxy`, `sandbox-wrap` and `sensor`; list only the control points proved for this agent, and `hook` only when `hook.supported` is true), the agent's discovery patterns (binary paths, config files, MCP registry locations), its `icon`, `support_tier` and, for an agent with a native hook, the hook's `response_format`, `block_signal`, `default_event`, `install_layout` (with its `script` when the agent loads a script instead of a JSON file) and payload hints. Name every event the agent offers before the action in `events`: `all_events` then lists only the events that are observed, and the installer writes one hook for each event in `events`. Never include commands to execute, remote URLs to fetch, or environment mutations in a content manifest (`CONTRIBUTING.md`).
   Under `routes.artifacts`, list where the agent keeps `skills`, `plugins`, `rules`, `commands` and `subagents`. A bare path takes the usual layout of its section; write `{path, mode}` for anything else (`skill-dirs`, `plugin-dirs`, `file`, or `files` with an `extension`). A `rules` route always names its mode, because a rules path can be one file or a folder. Which of these items look risky is decided by the [artifact-inspection pack](../../packs/README.md#artifact-inspection), not by the manifest.
3. Regenerate everything derived from the catalogue (protected paths, L0 images and exports, fast-floor tables, sensor tables, icons and the support list): `cargo run -p grdr-interface-gen`. `cargo run -p grdr-interface-gen -- --check` fails while any generated file is stale.
4. Supply at least one benign negative fixture and one positive match fixture with synthetic inputs.
5. Run full verification:

```powershell
cargo test -p grdr-agents --locked
node scripts/check-architecture.mjs
```
