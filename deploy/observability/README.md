# deploy/observability

Deployable monitoring and alerting rules for Guardrails servers.

## What is here

- [`slo-rules.yaml`](slo-rules.yaml): Prometheus recording rules and multi-window burn-rate alerts for fast-path latency, ingest error ratio, and cell headroom.

## Use it

Load `slo-rules.yaml` into your Prometheus or Alertmanager rule evaluation pipeline alongside your server deployment.

## Related

- [`../../docs/ops/hosted-gate.md`](../../docs/ops/hosted-gate.md): readiness checklist referencing these alerts.
- [`../../contracts/ops-bounds.toml`](../../contracts/ops-bounds.toml): cell capacity and rollout safety limits.
