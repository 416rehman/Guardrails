# lists

Lists the policy engine and the scanners share, kept as data so changing them needs no code change.

## What it contains

- `protected-paths.yaml`: path patterns for agent control files and other protected locations.
- `signal-patterns.yaml`: command patterns, such as destructive commands.
- `network-endpoints.yaml`: network destinations the rules treat specially.
- `content-recognisers.yaml`: patterns that recognise secrets and similar content in text.
- `intel-governance.yaml`: rules for what threat intelligence may be published and trusted ([`grdr-intel`](../../crates/grdr-intel/)).
- `l0-agent-images.yaml`: program image names of the catalogue agents, used by the [`l0`](../l0/) detections. It is generated from the catalogue agent entries; do not edit it by hand.
- `compile-targets.yaml`: how a deny rule is written for other agents' own settings formats: Claude Code, Codex, OpenShell, DefenseClaw and Numbat.
- `pack.toml`: the manifest.

The engine embeds these files when it is built (`grdr-core`, `grdr-intel`), so a change takes effect after a rebuild.

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-intel --locked
```

## Related

- [`essentials`](../essentials/), [`egress`](../egress/), [`secrets`](../secrets/): packs with their own lists for their rules.
