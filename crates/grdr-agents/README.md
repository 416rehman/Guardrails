# grdr-agents

Finds the AI coding agents, Model Context Protocol (MCP) servers and agent SDKs on a machine, and installs or removes the Guardrails hook in each agent's settings.

## Who uses it

The `grdr` command (`grdr scan`, `grdr doctor`, `grdr hook ...`) and the contributors who add support for a new agent.

## What it does

- **Discovery**: looks in the usual places for each agent and reads its MCP server list. Which agents and where to look is data, not code: it comes from the catalogue in [`packs/catalogue/`](../../packs/catalogue/), so adding an agent means adding a YAML file.
- **Skills, rules, commands, subagents and plugins**: finds them on the routes each catalogue entry lists (each route declares `skill-dirs`, `plugin-dirs`, `files` with an extension, or `file`) and fingerprints their files. An item's id (`skl_`, `plg_` or `art_` plus 26 characters) comes from its install scope, the route that led to it and its path below that route, so it is the same on every device and stays put when the content changes. The content digest is the version. Two skills with the same name under different agents get different ids. An item reached through several routes or through a home folder that is also the workspace is listed once, and every agent that shares its route is named in `source_agents`. What is risky about an artifact is decided by the [artifact-inspection pack](../../packs/README.md#artifact-inspection), so a new warning is a pack update, not a software release. `InspectionPack::load_signed_dir` and `InspectionPack::load_signed_dir_with_min_version` verify a signed copy delivered through a ring or the air-gap mirror (runtime wiring in `programs/` and pack-ID signer scoping in `trust-roots.toml` are tracked separately).
- **One entry per agent**: every other list that names agents is derived from the catalogue entry. The hook format table, the agent control paths every Mode protects (`packs/agents/lists/agent-control-files.yaml`), the L0 agent image list (`packs/lists/l0-agent-images.yaml`), the console icons and the macOS sandbox table are generated from it by `cargo run -p grdr-interface-gen`, whose `--check` mode fails when a generated file is out of date, and a test fails when a pack names an agent the catalogue does not have.
- **Discovery over a snapshot**: `snapshot_fs::SnapshotLocalFs` presents files a privileged process captured as a read-only filesystem, so the sandboxed engine runs the four passes on them without touching the disk. `AgentCatalogue::with_entry` layers a runtime catalogue entry over the one built into the release, and `route_plan` lists the paths and model hosts the catalogue makes worth looking at. A new agent is a signed catalogue pack, not a new build: `catalogue_packs::CatalogueStack` layers the packs in the order catalogue, provider, organisation. Only the catalogue layer may replace an entry; a provider or organisation entry adds a type, with a new id and none of the program names, packages, extensions, state folders or command-line markers another entry already routes. A pack file that stops verifying keeps the entry accepted from it before, so a damaged file never hides an agent, and a deleted file removes its entry. `discover_local_agents_with` and `discover_from_roots_with_catalogue` take the catalogue the caller loaded. A process that matches no catalogue entry but calls a model host and then acts in a loop is listed as a `shadow-agent`, and observed hosts, signers and artifact digests feed the declared-versus-observed diff. YAML agent configurations, such as `.continue/config.yaml`, are read for MCP servers like JSON and TOML ones.
- **Building blocks**: scans a workspace for agent SDKs and frameworks listed in [`packs/building-blocks/`](../../packs/building-blocks/), within fixed time and size budgets.
- **Hook install and removal**: shows a dry-run diff, writes the hook where the agent loads it (a JSON hooks file, one executable per event, or a plugin module, as the catalogue entry's `install_layout` says), keeps a journal, and restores or removes it on uninstall (`install_hook`, `uninstall_hook`, `hook_status`). A script it did not write is never replaced.
- **Hook health**: a canary check that proves the hook really runs.
- **Inventory**: compares what is declared with what is observed, notes drift, and exports an agent bill of materials in CycloneDX 1.7 or OCSF (an open security event schema) format.
- **Credential inventory**: lists where credentials are stored, using the locators in [`packs/credential-locator/`](../../packs/credential-locator/).
- **Triage** of findings, and importers for external agent catalogues.
- Windows process and telemetry discovery, and rendering of device-management (MDM) snippets.

## Use it

```sh
cargo run -p grdr -- scan
cargo test -p grdr-agents --locked
```

Run the [discovery recall lab](examples/discovery_recall/README.md) to see how
often passes 2 and 3 recognize generated coding agents and how often they flag
LLM clients that don't follow model tool requests.

## Features

- `content-scan` (enabled by default): includes `grdr-core` for `build_credential_inventory_record` deterministic secret scanning. Disable default features (`--no-default-features`) to drop `grdr-core` while keeping discovery, catalogues, hook dialects and codecs, install/uninstall, canary checks, building blocks, ABOM, triage, importers and credential locator loading.

## Related

- [`grdr-discover`](../grdr-discover/): agent identity, behavioural discovery and the YAML parser.
- [`packs/catalogue`](../../packs/catalogue/): the agent list.
- [`packs/artifact-inspection`](../../packs/README.md#artifact-inspection): the rules that flag a risky skill, rule or plugin.
- [`grdr`](../../programs/grdr/): the command line that calls this crate.
- [Adding an agent manifest](../../docs/extending/adding-an-agent-manifest.md): the walkthrough.
