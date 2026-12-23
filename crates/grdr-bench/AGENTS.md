# grdr-bench

layer: tool   privilege: none   renders: none
surface: internal   squad: server   trust core: no
stability: internal
design: docs/design/20-server-platform-and-storage.md sections 1 and 11; notes: S-02, S-03 and S-24

## Purpose
Deterministic capacity benchmarks of the server: the lake (S-02), the bus (S-03) and one cell (S-24). Each suite reads its sizes and budgets from `contracts/limits.toml` and returns a JSON `Report`.

## Invariants
- The same `seed` and profile give the same workload; only the timings vary.
- Every size and budget comes from `[server.scale.*]`, `[server.ingest]`, `[server.lake]` or `[server.tier0]`; no number of a workload is written here.
- A metric over its budget sets `within_budget` to false; the process fails only with `--check`.
- S-24 starts `grdr-server` as a child process on loopback ports it chose, with a random token, and stops it at the end.
- A tool crate: nothing links it into a program, and a layer 0 to 4 crate depends on it only in `dev-dependencies`.

## Allowed dependencies
`grdr-bus-log`, `grdr-lake`, `grdr-ports`, `grdr-ports-testkit`, `grdr-schema`, `grdr-model`, `grdr-crypto`. No new dependency without its own item.

## How to test
- `cargo test --locked -p grdr-bench`
- Smoke run: `cargo run --locked -p grdr-bench -- all --profile smoke --check`
- Full run on dedicated hardware: add `--profile full`.

## Data classes
Reads: synthetic events only. Writes: a scratch directory it removes, and the report. Logs: none.

## Limits
Bounds in `contracts/limits.toml`: `[server.scale.smoke]`, `[server.scale.full]`.

## Do not
- Write a workload size, rate or budget in code.
- Weaken a budget to make a run pass.
