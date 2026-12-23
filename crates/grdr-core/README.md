# grdr-core

The decision engine. It takes one thing an agent wants to do and answers with a Verdict.

## Who uses it

The evaluation engine program (`grdr-engine`), the `grdr` command line (offline `check`), the server's policy tester, the proxy and Model Context Protocol (MCP) broker, and anyone embedding Guardrails decisions in their own tool.

## What it does

- **Policy** (`policy`): loads Cedar policy packs, applies Grants and the kill switch, and returns a Verdict and Receipt data. It ships the Essentials pack. `Engine` keeps per-session state between calls. It also compiles rules down into an agent's own settings: the target declares a `json-settings` or `toml-config` renderer in [`packs/lists/compile-targets.yaml`](../../packs/lists/compile-targets.yaml), so another agent needs an entry and no code. A rule can test `context.schedule` (the active schedule window names, the UTC hour and weekday, and whether a maintenance window is active), which the engine derives from the decision timestamp and the window lists, never from a clock; a verdict cached for such a rule expires at the next window edge. Named IANA zones resolve with `jiff` platform defaults (bundled tzdb on Windows and `wasm32`, system `/usr/share/zoneinfo` on Linux and macOS), so hosts with different system tzdata versions may resolve the same IANA zone differently; `UTC` and fixed offsets are identical across hosts. It also writes an organisation's packs as a signed policy repository (`grdr.toml`, `layers/`, `packs/`, plus a manifest of file hashes and one signature) and verifies one against the organisation keys a caller pins, so a policy can move between servers as plain files. The `effective_policy_hash` of a set of packs ignores pack order, signatures and hit counters, so two servers holding the same policy report the same hash.
- **Analyse** (`analyze`): turns raw input into facts a rule can use. It parses POSIX shell, PowerShell and cmd command lines, classifies paths and network targets, scans content for secrets and decodes nested encodings within fixed budgets. It also reads what a command or tool-server call will write, send or delete from the argument roles in [`packs/lists/argument-roles.yaml`](../../packs/lists/), so the Essentials rules judge the effect rather than the spelling.
- **Detect** (`detect`): runs detection rules written in a Sigma-like YAML form, checks pack signatures and handles the kill switch. The agent versions in which a behaviour holds come from [`packs/lists/agent-version-gates.yaml`](../../packs/lists/agent-version-gates.yaml). A Finding is checked against scoped, expiring suppressions before it is raised (`detect::suppression`): a suppressed match is counted and recorded but raises nothing. A rule declares typed tunables, such as a threshold or window, that organisation, group and device layers can change within bounds, and a locked value cannot be loosened further down (`detect::tunables`).
- **Session** (`session`): tracks what happened earlier in a session (for example a secret was read, then data left), applies session rules, and keeps the enforcement overlay (`overlay`) separate from [`grdr-session-join`](../grdr-session-join/). Session rule thresholds, including the mass-change breaker, come from the rules resolved for the session's organisation, groups and device (`session::tunables`). The policy `Engine` keeps a bounded number of sessions in memory (`endpoint.session` in `contracts/limits.toml`) and never evicts a session that carries a label or is frozen: clean sessions go first, least recently used first.
- **Audit** (`audit`): hash commitments and hash trees (Merkle trees, which let you prove one record belongs to a log without showing the rest) for the tamper-evident log.
- **Compile** (`compile`): builds the small floor table that [`grdr-fastpath`](../grdr-fastpath/) checks when the engine is unreachable. A `@final` Block rule whose Cedar condition names a list term, such as the `agent-control` class or the `--no-sandbox` flag, gets the paths and flags of that list as its patterns, so the floor table and the native settings fragments read the same rows. A rule reaches Claude Code settings or Codex requirements only when every action it covers can be enforced there; the rest stays with the engine. The pack keeps its declared matcher. A condition that is not one list term (a conjunction, a session fact) adds none, and the engine decides it.

## Use it

```toml
grdr-core = { workspace = true }
```

```sh
cargo test -p grdr-core --locked
```

From the command line, `grdr check --action file.write --target .claude/settings.json` runs this engine offline (see [`programs/grdr`](../../programs/grdr/)).

## Status

Used today by the engine program, the CLI, the server, the proxy and the MCP broker. The packs it loads are in [`packs/`](../../packs/). The crate makes no network calls.

## Related

- [`grdr-discover`](../grdr-discover/): agent identity, behavioural discovery and the YAML parser.
- [`grdr-session-join`](../grdr-session-join/): rule-free session/process/hook correlation and outward pseudonyms.
- [`grdr-model`](../grdr-model/): the types it reads and returns.
- [`grdr-policy-ref`](../grdr-policy-ref/): an independent second implementation used to cross-check it.
