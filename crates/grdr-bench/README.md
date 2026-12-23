# grdr-bench

Measures how much one Guardrails server can take. It runs three repeatable benchmarks and writes a JSON report of each.

## Who uses it

The people who run releases and size a deployment: it shows whether the storage, the message bus and a whole server cell hold their published limits, and it keeps those limits honest as the code changes.

## What it measures

- **S-02, the event lake:** how soon a new event can be read back, how fast a session timeline and a 30-day summary load, how many objects and requests one organisation uses a day, and how long a commit takes.
- **S-03, the message bus:** how fast the bus acknowledges an event, how late a detection sees it, how much the log grows per event, and whether any acknowledged message is lost when the bus fails over.
- **S-24, one cell:** decisions per second at a steady load and in a burst, new connections per second, and how fast decisions stay while the slowest kind of request is saturating the server.

## Use it

```sh
cargo run --locked -p grdr-bench -- all --profile smoke --check
```

- `s02`, `s03`, `s24` or `all` picks the benchmark. `s24` starts `grdr-server` from the same build folder; pass `--server <path>` for another binary.
- `--profile smoke` is small enough for CI. `--profile full` is for dedicated hardware.
- `--out report.json` writes the report to a file. `--check` makes the command fail when a number is over its budget.

The sizes of both profiles and every budget are in [`contracts/limits.toml`](../../contracts/limits.toml): `[server.scale.smoke]`, `[server.scale.full]`, `[server.ingest]`, `[server.lake]` and `[server.tier0]`. Change them there; the same seed always produces the same events.

## Related

- [`grdr-lake`](../grdr-lake/) and [`grdr-bus-log`](../grdr-bus-log/): the storage it measures.
- [`grdr-server`](../../programs/grdr-server/): the server S-24 runs.
