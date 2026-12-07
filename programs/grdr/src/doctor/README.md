# grdr doctor

Read-only endpoint diagnostics for `grdr`.

## What it checks

Each diagnostic section comes from one table and reports a state, a coded reason, a plain summary, and a fix command when action is needed:

- `service`: whether the local OS service is installed and running.
- `daemon`: whether `grdr-daemon` answers over peer-verified local IPC and whether its subsystems are healthy.
- `profile`: whether the active install profile and tamper grade match what you requested.
- `enrolment`: whether this machine is standalone or enrolled, and whether an enrolled server is reachable over verified TLS.
- `hooks`: per-agent hook health across discovered coding agents, and which agents have no hook format Guardrails can answer.
- `updates`: update authority, active slot metadata, and installed component versions.
- `net`: network mode (`standard` or `isolated`), egress allow-list, proxy or custom CA environment indicators, and uplink/server reachability.
- `crypto`: the compiled FIPS profile and the startup cryptographic self-test.
- `telemetry`: platform diagnostic-data exposure advisories (Windows optional telemetry).
- `processes`: grouped summary of running coding-agent processes and WSL bridges.

## Use it

```sh
grdr doctor
grdr doctor --profile protected --strict
grdr doctor net
grdr doctor --json
```

`grdr doctor` exits `0` when all evaluated checks meet the configured assurance (and no advisories fail under `--strict`), `1` when any check fails, and `2` for invalid arguments or unknown section filters.
