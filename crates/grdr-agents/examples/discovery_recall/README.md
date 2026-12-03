# Discovery recall lab

The discovery recall lab runs generated coding agents and ordinary LLM clients
against a replay model on loopback. It uses the same building-block scanner, pack
and behavioral classifier as Guardrails. The lab requires Python 3 and Node.js
on `PATH`. It runs offline and uses its own temporary directories.

From the repository root, run the public suite or supply a separate suite for a
held-out evaluation.

```sh
cargo run --locked -p grdr-agents --example discovery_recall
cargo run --locked -p grdr-agents --example discovery_recall -- --held-out /path/to/held-out.json
```

Use [public.json](public.json) as the suite format. Each cell declares the
workload label, packaging, visibility, connection reuse, number of model turns,
and tool behavior. A dependency entry writes package metadata for the scanner.
Keep the active held-out suite outside the repository. The runner rejects public
workload combinations even if the visibility, turn count or exact delay changes.

The JSON scorecard shows overall recall and precision, with breakdowns by
packaging, visibility, their intersection, and tool type. Recall counts agents
that reach `agent-suspected` or `agent` within 15 minutes of starting. Its
denominator is the number of agents reachable in that visibility tier. The
report accounts for unreachable agents and reasons alongside the rate. Precision
counts how many flagged workloads were agents. A rate with no eligible runs is
`null`. Rates include 95 percent Wilson intervals. Groups below 200 runs in the
rate denominator show `insufficient-samples`.

The scorecard identifies its evidence source as `instrumented-loopback-replay`.
The workloads open real sockets and perform real child-process, file, or
in-process actions. The lab records model exchanges and tool completions and
limits what the classifier sees according to the selected visibility tier.
Dependency metadata and replay events measure the discovery passes in isolation.
Platform sensor recall, provider DNS and TLS coverage, and the macOS Network
Extension comparison require runs with those data sources on the lab hosts.
