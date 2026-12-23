# Synthetic sensor

A server can look healthy and still have stopped judging actions. The synthetic sensor checks that it has not, by exercising the five paths a Guardrails deployment depends on, on a schedule, from inside the server.

| Path | What the probe does |
| --- | --- |
| `decide` | Asks for a verdict on a dry run and expects an answer |
| `ingest` | Takes the store's write lock, the lock every ingested batch commits under |
| `detect` | Runs a known-bad sequence (a secret read followed by a send to an outside host) through a scratch copy of the detection engine and expects the secret-read-to-external-sink rule to fire |
| `approval` | Signs with the approval signing key |
| `query` | Reads the store the Console queries |

The probes write nothing to any organisation. The `detect` probe uses its own scratch store, so it never raises a Finding, never appears in `detect_events_total` and never reaches an analyst.

## When it alarms

A probe runs every `server.watchdog.probe_interval_s` (300 s) and is given `server.watchdog.probe_timeout_ms` to answer. One miss marks the path as failing. A path that keeps failing for `server.watchdog.alarm_after_s` (600 s, the O-1 target) alarms: `grdr_server_watchdog_alarm{path="..."}` goes to 1 and the server logs `GRDR-OBS-0002`. The first pass clears it. All three values are in `contracts/limits.toml`.

The alarm does not depend on the server noticing itself. The Prometheus rules in [`deploy/observability`](../../../../deploy/observability/README.md) also fire when the last pass is older than the alarm window, and when the series disappear.
