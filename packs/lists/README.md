# lists

Lists the policy engine and the scanners share, kept as data so changing them needs no code change.

## What it contains

- `protected-paths.yaml`: path patterns for agent control files and other protected locations.
- `signal-patterns.yaml`: command patterns, such as destructive commands.
- `argument-roles.yaml`: for each program, which operands and flags are write targets, delete targets or network destinations, which flag sets mean deleting a whole tree, how inline interpreter code is read, and which argument of a tool-server call is a path. The shell analyser turns each match into an effect, so `cp`, `sed -i`, a Python one-liner and a native file write get the same verdict. Add a program as one row; no code changes.
- `command-wrappers.yaml`: inline interpreter flags and dynamic code patterns, command-executing config wrapper keys (such as `git -c core.sshCommand`), and dynamic process launchers that mark non-static inline invocations as unresolved.
- `content-sources.yaml`: maps commands (such as `gh issue view`, `git clone` of a non-organisation remote, `curl` and `wget`), dependency path reads (`node_modules` and `vendor`), and Model Context Protocol (MCP) responses to untrusted content-source labels (`untrusted-repo`, `untrusted-web`, `untrusted-mcp`), plus the instruction-phrasing list used to scan MCP descriptions and responses.
- `network-endpoints.yaml`: network destinations the rules treat specially.
- `content-recognisers.yaml`: patterns that recognise secrets and similar content in text. Content is scanned with them when it is captured, [`grdr-export`](../../crates/grdr-export/) and the [`grdr-proxy`](../../programs/grdr-proxy/) telemetry receiver use the same secret patterns to hide values before an event leaves for a log or security tool.
- `secret-markers.yaml`: the names whose values are always hidden (`secret_key_names`: header, field, attribute and query parameter names such as `authorization`, `api_key` and `password`, also hidden as `name=` assignments in text), the auth schemes (`Bearer`, `Basic`, `Splunk`, `Token`) and the replacement text. [`grdr-export`](../../crates/grdr-export/) and the [`grdr-proxy`](../../programs/grdr-proxy/) telemetry receiver both read it. A list with an unknown key, an entry under three characters or an entry that appears in the replacement text is refused.
- `intel-governance.yaml`: rules for what threat intelligence may be published and trusted ([`grdr-intel`](../../crates/grdr-intel/)).
- `l0-agent-images.yaml`: program image names of the catalogue agents, used by the [`l0`](../l0/) detections. It is generated from the catalogue agent entries; do not edit it by hand.
- `compile-targets.yaml`: how a deny rule is written into an agent's or tool's own settings. A target names its `renderer`: `json-settings` (fixed settings plus a list of tool deny patterns at `deny_path`), `toml-config` (fixed settings, forbidden commands and denied MCP servers under the tables its layout names) or `generic` (one entry per rule). A new agent whose native settings are JSON or TOML is one more entry, with no code change. Shipped targets: Claude Code, Codex, OpenShell, DefenseClaw and Numbat.
- `agent-version-gates.yaml`: the agent versions in which a behaviour holds, such as project settings being able to switch permission prompts off. A detection names a gate, and the version range lives here ([`grdr-core`](../../crates/grdr-core/)).
- `seccomp-syscalls.yaml`, `seccomp-sockets.yaml`: the system calls and socket families the Linux launcher filter acts on ([`grdr-sandbox-engine`](../../crates/grdr-sandbox-engine/)).
- `sandbox-worker-profiles.yaml`: the system-call profile of each worker Guardrails starts itself, the engine and wrapped MCP servers, as additions to and removals from the default denials.
- `macos-runtime-read-paths.yaml`: what a process under a generated macOS Seatbelt profile may read besides its own folders, and the macOS credential stores it may never touch ([`grdr-sensor-macos`](../../crates/grdr-sensor-macos/)).
- `schedule-windows.yaml`: named time windows a policy rule can test with `context.schedule.window_tags`: `business-hours` (Monday to Friday 09:00 to 17:00 UTC) and an empty `change-freeze`. A `recurring` window has a `timezone` (`UTC`, a fixed offset such as `+02:00`, or an IANA name), `days`, and `start` and `end` times; a `maintenance` window has explicit `ranges` of RFC 3339 `from` and `to`. An organisation sets its own hours, or adds windows, in its policy layer with the same fields; no rule or program changes. A list with an unknown key, an unknown day or zone, or a range that ends before it starts is refused.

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
