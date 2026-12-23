# Server metrics

The server serves Prometheus metrics on a listener of its own, so a monitoring system can scrape request, sign-in refusal, detection and storage health series without touching the Console or Operator origins. It can also push the same series to an OpenTelemetry collector.

## Turn it on

| Where | How |
| --- | --- |
| Boot file | `[server.metrics]` with `listen = "127.0.0.1:9090"` |
| Environment | `GRDR_METRICS_BIND=127.0.0.1:9090` |
| Command line | `--metrics-bind 127.0.0.1:9090` |

The listener is off until you set an address, because 9090 is also the port Prometheus itself uses. The container image sets `0.0.0.0:9090`, and the Helm chart does when `metrics.enabled` is true. The address must differ from the Console, Operator and management listeners. Set it to a network address only on a network you control: the endpoint needs no credential and carries no tenant content.

Scrape `/metrics` on that address. It is the only path the listener serves; `/metrics` on the Console or Operator origin is a plain 404 and never the web application's page.

## What you get

All series start with `grdr_server_`.

| Series | Labels | Meaning |
| --- | --- | --- |
| `requests_total` | `plane`, `class`, `outcome` | Requests served, by realm, kind of work and result |
| `request_duration_seconds` | `plane`, `class` | Request latency histogram |
| `auth_denials_total` | `plane`, `reason` | Requests refused before their work began |
| `detect_events_total`, `detect_findings_total` | none | Events judged by detection and Findings it raised |
| `detect_last_run_timestamp_seconds` | none | When detection last judged an event |
| `storage_up` | none | 1 while the stores answer a health check |
| `watchdog_last_pass_timestamp_seconds`, `watchdog_probe_failures_total`, `watchdog_alarm` | `path` | The synthetic sensor, see [the watchdog](../watchdog/README.md) |

Every label value comes from a fixed list: the realm, the result, the refusal reason, the probed path and a request class. Request classes are declared in [`request_classes.toml`](request_classes.toml) and anything unlisted counts as `other`. No label ever holds an organisation, user, device, agent text, path or token. The latency bounds and the number of classes are set in `contracts/limits.toml` under `server.metrics`.

## Push to OpenTelemetry

Set `server.metrics.otlp_endpoint` (`GRDR_METRICS_OTLP_ENDPOINT`) to an OTLP/HTTP endpoint and the server pushes the same series to `<endpoint>/v1/metrics` every `server.metrics.otlp_export_interval_s` seconds. Pushes go through the server's outbound network policy, so a collector on a private address needs its range listed in `server.metrics.otlp_allowed_internal_ranges` (`GRDR_METRICS_OTLP_ALLOWED_RANGES`). A failed push logs `GRDR-OBS-0003` and the next interval tries again; scraping is unaffected.

## Alerts

Ready-made recording rules, 28-day burn-rate alerts and Alertmanager routing with outage windows are in [`deploy/observability`](../../../../deploy/observability/README.md).

## If something is wrong

| Code | Meaning |
| --- | --- |
| `GRDR-OBS-0001` | The metrics registry could not be set up; the server stops starting |
| `GRDR-OBS-0002` | A synthetic probe path has been failing for the whole alarm window |
| `GRDR-OBS-0003` | An OpenTelemetry push failed |
