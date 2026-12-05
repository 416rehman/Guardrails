# helm

Helm charts for running Guardrails on Kubernetes 1.31 or newer.

## Who uses it

Platform teams who run the server or the Linux node sensor in a cluster.

## Charts

- [`grdr-server`](grdr-server/): the server. It has a Console service, a separate Operator service, an optional ingress for each, a pod disruption budget when more than one replica runs, an optional autoscaler and network policies. The default profile is `ha` with one replica, upgraded with the `Recreate` strategy so the old server pod stops before the new one starts. The chart refuses to render when:
  - `replicaCount` is above 1, `autoscaling.enabled` is set, or `upgrade.strategy` is `RollingUpdate` (which can run the new pod beside the stopping one) for a profile that `[platform.replica_safe]` in `contracts/support.toml` does not mark safe for several replicas. No profile is marked safe yet: replicas do not share all their state, so a second one would overwrite the first one's records ([server profiles](../../docs/product/operate/server-profiles.md#server-replicas)),
  - `image.digest` is empty, all zeros or not a SHA-256 digest (images are pinned by digest, never by tag),
  - `operator.existingSecret` is not set while the Operator plane is on,
  - `secrets.bootstrapExistingSecret` is not set for the Console listener,
  - `storage.database.existingSecret` is not set for the `ha` and `distributed` profiles,
  - an enabled plane has no TLS Secret containing `tls.crt` and `tls.key`,
  - an Ingress is missing its hostname, public TLS Secret or upstream TLS Secret (`proxyTlsExistingSecret`),
  - `storage.nats.url` is missing or is not a `tls://host:port` address for `distributed`,
  - the Console public URL and Operator ingress use the same hostname,
  - the API, Operator or management listeners use the same pod port,
  - `pkcs11Sidecar.enabled` is set for this build, which uses the local Keys backend,
  - both the Console ingress and `publicUrl` are unset. With a Console ingress, the chart uses its HTTPS origin.

  For an authenticated NATS cluster, set `storage.nats.existingSecret` to a Secret with a `nats.creds` key. The server and preflight read this file and use the same TLS settings.
- [`grdr-node-sensor`](grdr-node-sensor/): the Linux node sensor, as a DaemonSet, as a sidecar for agent pods, or both (`mode`: `daemonset`, `sidecar` or `hybrid`). It includes admission policy templates and network policies.
  - The DaemonSet runs in node-sensor mode by default: host process ids, the containerd socket (`daemonset.criSocketPath` for another runtime) and a writable `/sys/fs/bpf`. Its state (device identity, epoch, spool and the kernel object's anti-rollback floor) is kept on the node at `daemonset.stateHostPath` (`/var/lib/grdr`), so a restarted pod is the same device.
  - To load the kernel sensor, set `daemonset.kernelObject.path=/usr/lib/grdr/grdr-kernel-object.o` and `daemonset.kernelObject.manifestPublicKey` to the release key that signed it.
  - Set `daemonset.hostNetwork=true` to see the traffic of host-network pods. Network policies do not apply to a host-network pod.
  - For `runsc` (gVisor) nodes, set `daemonset.seccheck.enabled=true`. The socket is `<daemonset.seccheck.hostDir>/seccheck/seccheck.sock` on each node (`/run/grdr/seccheck/seccheck.sock` by default); name it as the `remote` sink endpoint in the runsc pod-init config, with the `container/start`, `sentry/execve`, `syscall/openat` and `syscall/connect` points and at least the `container_id`, `time`, `thread_id`, `thread_group_id`, `cwd` and `process_name` context fields (a point without its container id is dropped).
  - The sidecar template adds the sensor as a native sidecar (an init container with `restartPolicy: Always`), so it starts before the agent container and stops after it.

## Use it

Render a chart to check your values:

```sh
helm template grdr deploy/helm/grdr-server \
  --set image.digest=sha256:<64 hex digits of your image> \
  --set publicUrl=https://grdr.example.internal \
  --set secrets.bootstrapExistingSecret=<console credentials secret> \
  --set secrets.tlsExistingSecret=<console TLS secret> \
  --set operator.existingSecret=<secret> \
  --set operator.tlsExistingSecret=<operator TLS secret> \
  --set storage.database.existingSecret=<secret>
```

Get the image digest from the release manifest for the version you install. Create the Secrets in the cluster first. Put separate `api-token` and `enroll-token` values in the Console credentials Secret, and a distinct `operator-token` in the Operator credentials Secret. Put the application DSN in the database Secret's `database-url` key and the migration owner DSN in its `migration-url` key. Give the application role read access to the migration ledger and the privileges required for the application tables.

The chart can use each Ingress TLS Secret as its HTTPS backend identity when a separate backend Secret is omitted. For an enabled Ingress, set `ingress.proxyTlsExistingSecret` or `operator.ingress.proxyTlsExistingSecret` to a Secret containing `ca.crt` for the corresponding backend identity. The backend certificate must cover that Ingress hostname. The chart configures ingress-nginx to verify the backend name and CA over TLS 1.3. With another controller, configure equivalent backend verification or use the chart's Services with your own routes.

For Operator client authentication, set `operator.clientCA.existingSecret` to a Secret containing `ca.crt`. With an Operator Ingress, add a client certificate and key (`tls.crt` and `tls.key`) issued by that CA to `operator.ingress.proxyTlsExistingSecret`. The controller authenticates each client and applies the source allow-list. It presents its own certificate to the Operator listener. Add the controller's namespace to `operator.ingress.allowNamespaces`. For direct Operator Service access, keep the Ingress disabled and use port forwarding with your own client certificate.

Both DSNs must use the same host, database and default schema. The init container verifies the target before applying migrations.

For HA and Distributed, create the outbox Secret with a data entry named `key` containing a random 32-byte key. The chart uses `<release>-outbox` by default. Set `secrets.outboxExistingSecret` to use a different Secret. The `schema` init container applies additive migrations before replicas start. Give the runtime role read access to `schema_migrations`, `USAGE` and `SELECT` on sequences (`grdr_job_fence`), and `SELECT, INSERT` on `grdr_delivery_key`.

To check every chart and the cases that must fail, run `node scripts/verify-deploy-artifacts.mjs`.

## Status

Metrics are disabled in the chart values; they stay off until the server exposes a metrics listener, which it does not do yet.

## Related

- [`../terraform`](../terraform/): modules that install the server chart with cloud resources.
- [`../docker`](../docker/): the images.
