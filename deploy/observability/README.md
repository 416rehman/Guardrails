# deploy/observability

Deployable monitoring and alerting rules for Guardrails servers.

## What is here

- [`slo-objectives.toml`](slo-objectives.toml): the objectives, their burn policies and any planned outage windows. Edit this file.
- [`slo-rules.yaml`](slo-rules.yaml): Prometheus recording rules, 28-day multi-window burn-rate alerts (page at 14.4x over 1 hour confirmed over 5 minutes and at 6x over 6 hours confirmed over 30 minutes, ticket at 1x over 3 days) and the synthetic sensor alerts. Generated.
- [`alertmanager.yaml`](alertmanager.yaml): routing for those alerts, pages and tickets, with notifications muted during your outage windows. Generated.
- [`build_rules.py`](build_rules.py) and [`test_rules.py`](test_rules.py): the generator and its tests.

## Use it

Turn on the server's metrics listener (see [Server metrics](../../programs/grdr-server/src/metrics/README.md)), scrape it from Prometheus, and load `slo-rules.yaml` as a rule file. Merge `alertmanager.yaml` into your Alertmanager configuration and put the page and ticket webhook addresses in the two files it names, so no address is stored in the configuration.

To plan an outage, add an `[[outage_window]]` to `slo-objectives.toml` (the example is in the file), then run:

```sh
python3 -I -B deploy/observability/build_rules.py
python3 -I -B deploy/observability/test_rules.py
```

Notifications stop while a window is active. The rules keep evaluating, so the outage still counts against the error budget.

The synthetic sensor alerts fire when a probed path (decide, ingest, detect, approval, query) has failed for 10 minutes, when its last pass is older than that, and when no sensor series is scraped at all.

The decide objective counts a request as slow when it is slower than the 0.16 second bucket, the nearest bound the server's histogram has to the 150 ms target.

## Related

- [`../../docs/ops/hosted-gate.md`](../../docs/ops/hosted-gate.md): readiness checklist referencing these alerts.
- [`../../contracts/ops-bounds.toml`](../../contracts/ops-bounds.toml): cell capacity and rollout safety limits.
