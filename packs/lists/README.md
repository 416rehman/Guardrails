# lists

Lists the policy engine and the scanners share, kept as data so changing them needs no code change.

## What it contains

- `protected-paths.yaml`: path patterns for agent control files and other protected locations.
- `signal-patterns.yaml`: command patterns, such as destructive commands.
- `network-endpoints.yaml`: network destinations the rules treat specially.
- `content-recognisers.yaml`: patterns that recognise secrets and similar content in text.
- `intel-governance.yaml`: rules for what threat intelligence may be published and trusted ([`grdr-intel`](../../crates/grdr-intel/)).
- `l0-agent-images.yaml`: program image names of agents, used by the [`l0`](../l0/) detections.
- `compile-targets.yaml`: how a deny rule is written for other agents' own settings formats: Claude Code, Codex, OpenShell, DefenseClaw and Numbat.
- `seccomp-syscalls.yaml`, `seccomp-sockets.yaml`: the system calls and socket families the Linux launcher filter acts on ([`grdr-sandbox-engine`](../../crates/grdr-sandbox-engine/)).
- `sandbox-worker-profiles.yaml`: the system-call profile of each worker Guardrails starts itself, the engine and wrapped MCP servers, as additions to and removals from the default denials.
- `macos-runtime-read-paths.yaml`: what a process under a generated macOS Seatbelt profile may read besides its own folders, and the macOS credential stores it may never touch ([`grdr-sensor-macos`](../../crates/grdr-sensor-macos/)).
- `pack.toml`: the manifest.

The programs that read these files embed them when they are built (`grdr-core`, `grdr-intel`, `grdr-sandbox-engine`, `grdr-sensor-macos`), so a change takes effect after a rebuild.

## Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-intel --locked
cargo test -p grdr-sandbox-engine -p grdr-sensor-macos --locked
```

## Related

- [`essentials`](../essentials/), [`egress`](../egress/), [`secrets`](../secrets/): packs with their own lists for their rules.
