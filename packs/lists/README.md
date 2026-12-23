# lists

Lists the policy engine and the scanners share, kept as data so changing them needs no code change.

## What it contains

- `protected-paths.yaml`: path patterns for agent control files and other protected locations.
- `signal-patterns.yaml`: command patterns, such as destructive commands.
- `network-endpoints.yaml`: network destinations the rules treat specially.
- `content-recognisers.yaml`: patterns that recognise secrets and similar content in text. Content is scanned with them when it is captured, and [`grdr-export`](../../crates/grdr-export/) uses the same secret patterns to hide values before an event leaves for a log or security tool.
- `secret-markers.yaml`: the header names whose values are always hidden on export, the auth schemes (`Bearer`, `Basic`, `Splunk`) and keys (`api_key=`, `password=` and others) whose values are hidden, and the replacement text. A list with an unknown key, an entry under three characters or an entry that appears in the replacement text is refused.
- `inventory-privacy.yaml`: how an endpoint reports where an item lives without naming the account (the root tokens `$HOME`, `$WORKSPACE`, `$MANAGED` and `$SYSTEM`, the system folders, the digest length), the report fields that hold a location or name a person, and the markers of a path into a home folder. [`grdr-model`](../../crates/grdr-model/) reads it for the endpoint and the server. A list with an unknown key, an unknown field or a field of the wrong data class is refused.
- `intel-governance.yaml`: rules for what threat intelligence may be published and trusted ([`grdr-intel`](../../crates/grdr-intel/)).
- `l0-agent-images.yaml`: program image names of the catalogue agents, used by the [`l0`](../l0/) detections. It is generated from the catalogue agent entries; do not edit it by hand.
- `compile-targets.yaml`: how a deny rule is written for other agents' own settings formats: Claude Code, Codex, OpenShell, DefenseClaw and Numbat.
- `seccomp-syscalls.yaml`, `seccomp-sockets.yaml`: the system calls and socket families the Linux launcher filter acts on ([`grdr-sandbox-engine`](../../crates/grdr-sandbox-engine/)).
- `sandbox-worker-profiles.yaml`: the system-call profile of each worker Guardrails starts itself, the engine and wrapped MCP servers, as additions to and removals from the default denials.
- `macos-runtime-read-paths.yaml`: what a process under a generated macOS Seatbelt profile may read besides its own folders, and the macOS credential stores it may never touch ([`grdr-sensor-macos`](../../crates/grdr-sensor-macos/)).
- `pack.toml`: the manifest.

The programs that read these files embed them when they are built (`grdr-core`, `grdr-intel`, `grdr-export`, `grdr-sandbox-engine`, `grdr-sensor-macos`), so a change takes effect after a rebuild.

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-intel --locked
cargo test -p grdr-export -p grdr-integrations -p grdr-conformance --locked
cargo test -p grdr-sandbox-engine -p grdr-sensor-macos --locked
```

## Related

- [`essentials`](../essentials/), [`egress`](../egress/), [`secrets`](../secrets/): packs with their own lists for their rules.
