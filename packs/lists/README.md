# lists

Lists the policy engine and the scanners share, kept as data so changing them needs no code change.

## What it contains

- `protected-paths.yaml`: path patterns for agent control files and other protected locations.
- `signal-patterns.yaml`: command patterns, such as destructive commands.
- `network-endpoints.yaml`: network destinations the rules treat specially.
- `content-recognisers.yaml`: patterns that recognise secrets and similar content in text. Content is scanned with them when it is captured, and [`grdr-export`](../../crates/grdr-export/) uses the same secret patterns to hide values before an event leaves for a log or security tool.
- `secret-markers.yaml`: the header names whose values are always hidden on export, the auth schemes (`Bearer`, `Basic`, `Splunk`) and keys (`api_key=`, `password=` and others) whose values are hidden, and the replacement text. A list with an unknown key, an entry under three characters or an entry that appears in the replacement text is refused.
- `intel-governance.yaml`: rules for what threat intelligence may be published and trusted ([`grdr-intel`](../../crates/grdr-intel/)).
- `l0-agent-images.yaml`: program image names of agents, used by the [`l0`](../l0/) detections.
- `compile-targets.yaml`: how a deny rule is written for other agents' own settings formats: Claude Code, Codex, OpenShell, DefenseClaw and Numbat.
- `pack.toml`: the manifest.

The engine embeds these files when it is built (`grdr-core`, `grdr-intel`, `grdr-export`), so a change takes effect after a rebuild.

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-intel --locked
cargo test -p grdr-export -p grdr-integrations -p grdr-conformance --locked
```

## Related

- [`essentials`](../essentials/), [`egress`](../egress/), [`secrets`](../secrets/): packs with their own lists for their rules.
