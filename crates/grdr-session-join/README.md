# grdr-session-join

Correlates processes, OS effects, hooks, and sub-agents into agent sessions with evidence grades and outward pseudonyms, without linking policy evaluation or detection rules.

## Who uses it

[`grdr-daemon`](../../programs/grdr-daemon/) (live process-tree session join), [`grdr-broker`](../grdr-broker/) (outward session pseudonyms), [`grdr-core`](../grdr-core/) (policy and rule overlay above this crate), and endpoint telemetry kits.

## What it does

- **Correlation join (`join`)**: selects the winning session across K1-K6 keys with tie-breaking, provenance evidence grades (0 to 4), actor kind classification, and late attribution supersession.
- **Effect join (`k_join`)**: binds OS effects to declared tool expectations by lineage, kernel exec tags, and command digests without guessing across ambiguous sessions.
- **Attribution hops (`hops`)**: loads [`attribution-hops.yaml`](../../packs/catalogue/attribution-hops.yaml), evaluates cross-process hop mediation, and enforces positive human-entry evidence floors.
- **Session lifecycle (`lifecycle`)**: tracks session lifecycle phases, boot isolation, started-before-install metadata, and bounded hot capacity from `[endpoint.session_join]` / `[endpoint.session]`. Older ended sessions spill to an attached `ColdStore` (`grdr-store-local`) and are recalled on close, freeze, or resume.
- **Lineage graph (`graph`)**: records causal edges, validates depth bounds for child spawns, walks ancestors and descendants within hop limits across hot memory and an attached `ColdStore`, detects lineage breaks, and formats outward identity tags. With no store attached (`RefuseSpill`), a full hot cache fails with `GRDR-SESS-0005` and drops nothing.
- **Reconciliation (`reconcile`)** and **Outward identity (`outward`)**: cross-checks hook claims against OS sensor observations and computes per-device `sp_` pseudonyms, launch tags, git commit patch-id receipts, and notes-push assessments.

## Use it

```toml
grdr-session-join = { workspace = true }
```

```sh
cargo test -p grdr-session-join --locked
```

## Status

Pure, sans-IO library crate: it performs no filesystem, clock, or network calls.

## Related

- [`grdr-discover`](../grdr-discover/): agent program identity, behavioural discovery, and YAML parsing.
- [`grdr-model`](../grdr-model/): shared domain vocabulary, action classes, approval grades, and coded errors.
- [`grdr-core`](../grdr-core/): policy evaluation and session rule overlay (`session::overlay`) built above this crate.
