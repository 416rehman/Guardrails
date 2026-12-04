# helm

Helm charts for running Guardrails on Kubernetes 1.31 or newer.

## Who uses it

Platform teams who run the server or the Linux node sensor in a cluster.

## Charts

- [`grdr-server`](grdr-server/): the server. It has a Console service, a separate Operator service, an optional ingress for each, a pod disruption budget, an optional autoscaler and network policies. The default profile is `ha` with two replicas. The chart refuses to render when:
  - `image.digest` is empty, all zeros or not a SHA-256 digest (images are pinned by digest, never by tag),
  - `operator.existingSecret` is not set while the Operator plane is on,
  - `storage.database.existingSecret` is not set for the `ha` and `distributed` profiles,
  - `storage.nats.url` is missing or is not a `tls://host:port` address for `distributed`,
  - an ingress has no host or no TLS secret,
  - the Console public URL and Operator ingress use the same hostname,
  - the API, Operator or management listeners use the same pod port,
  - `pkcs11Sidecar.enabled` is set for this build, which uses the local Keys backend,
  - both the Console ingress and `publicUrl` are unset. With a Console ingress, the chart uses its HTTPS origin.

  For an authenticated NATS cluster, set `storage.nats.existingSecret` to a Secret with a `nats.creds` key. The server and preflight read this file and use the same TLS settings.
- [`grdr-node-sensor`](grdr-node-sensor/): the Linux node sensor, as a DaemonSet, as a sidecar for agent pods, or both (`mode`: `daemonset`, `sidecar` or `hybrid`). It includes admission policy templates and network policies.

## Use it

Render a chart to check your values:

```sh
helm template grdr deploy/helm/grdr-server \
  --set image.digest=sha256:<64 hex digits of your image> \
  --set publicUrl=https://grdr.example.internal \
  --set operator.existingSecret=<secret> \
  --set storage.database.existingSecret=<secret>
```

Get the image digest from the release manifest for the version you install. Create the Secrets in the cluster first. The Operator Secret uses its own `operator-token` value. Put the application DSN in the database Secret's `database-url` key and the migration owner DSN in its `migration-url` key. Give the application role read access to the migration ledger and the privileges required for the application tables.

Both DSNs must use the same host, database and default schema. The init container verifies the target before applying migrations.

For HA and Distributed, create the outbox Secret with a data entry named `key` containing a random 32-byte key. The chart uses `<release>-outbox` by default. Set `secrets.outboxExistingSecret` to use a different Secret. The `schema` init container applies additive migrations before replicas start. Give the runtime role read access to `schema_migrations`, `USAGE` and `SELECT` on sequences (`grdr_job_fence`), and `SELECT, INSERT` on `grdr_delivery_key`.

To check every chart and the cases that must fail, run `node scripts/verify-deploy-artifacts.mjs`.

## Status

Metrics are disabled in the chart values; they stay off until the server exposes a metrics listener, which it does not do yet.

## Related

- [`../terraform`](../terraform/): modules that install the server chart with cloud resources.
- [`../docker`](../docker/): the images.
