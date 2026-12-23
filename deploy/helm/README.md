# helm

Helm charts for running Guardrails on Kubernetes 1.31 or newer.

## Who uses it

Platform teams who run the server or the Linux node sensor in a cluster.

## Charts

- [`grdr-server`](grdr-server/): the server. It has a Console service, a separate Operator service, an optional ingress for each, a pod disruption budget when more than one replica runs, an optional autoscaler and network policies. The default profile is `embedded`: one server pod with a volume of its own and no database. The `ha` and `distributed` profiles run one replica, upgraded with the `Recreate` strategy so the old server pod stops before the new one starts. The chart refuses to render when:
  - `replicaCount` is above 1, `autoscaling.enabled` is set, or `upgrade.strategy` is `RollingUpdate` (which can run the new pod beside the stopping one) for a profile that `[platform.replica_safe]` in `contracts/support.toml` does not mark safe for several replicas. No profile is marked safe yet: replicas do not share all their state, so a second one would overwrite the first one's records ([server profiles](../../docs/product/operate/server-profiles.md#server-replicas)),
  - `image.digest` is empty, all zeros or not a SHA-256 digest (images are pinned by digest, never by tag). The charts in a release carry their image digest; a chart taken from the source tree has none, so set `image.digest`,
  - `existingSecret` is not set,
  - `storage.database.existingSecret` is not set for the `ha` and `distributed` profiles,
  - `networkPolicy.allowEgressNamespaces` and `networkPolicy.allowEgressCidrs` are both empty for the `ha` and `distributed` profiles while the network policy is on (the server could not reach PostgreSQL),
  - an enabled Operator ingress has neither `operator.ingress.allowCidrs` nor `operator.ingress.allowNamespaces`, uses `allowNamespaces` without both `networkPolicy.enabled=true` and `operator.clientCA.existingSecret` (mTLS), or sets source-range annotations in `operator.ingress.annotations`,
  - an enabled plane has no TLS Secret containing `tls.crt` and `tls.key`,
  - an Ingress is missing its hostname, public TLS Secret or upstream TLS Secret (`proxyTlsExistingSecret`),
  - `storage.nats.url` is missing or is not a `tls://host:port` address for `distributed`,
  - the Console public URL and Operator ingress use the same hostname,
  - the API, Operator or management listeners use the same pod port,
  - both the Console ingress and `publicUrl` are unset. With a Console ingress, the chart uses its HTTPS origin.

  For an authenticated NATS cluster, set `storage.nats.existingSecret` to a Secret with a `nats.creds` key. The server and preflight read this file and use the same TLS settings.
- [`grdr-node-sensor`](grdr-node-sensor/): the Linux node sensor, as a DaemonSet, as a sidecar for agent pods, or both (`mode`: `daemonset`, `sidecar` or `hybrid`). It includes admission policy templates and network policies.
  - The DaemonSet runs in node-sensor mode by default: host process ids, the container runtime socket and a writable `/sys/fs/bpf`. Set `daemonset.criSocketPath` for your runtime: `/run/containerd/containerd.sock` (containerd, the default), `/run/crio/crio.sock` (CRI-O and OpenShift) or `/run/k3s/containerd/containerd.sock` (k3s). A node without that socket still starts and reports `cri_listing_failed`.
  - Its state (device identity, epoch, spool and the kernel object's anti-rollback floor) is kept on the node at `/var/lib/grdr-node-sensor/<release name>`, so a restarted pod is the same device and two releases are two devices. `daemonset.stateHostPath` overrides it; the path must name a `grdr` directory, outside `/etc`, `/usr`, `/proc`, `/sys` and `/dev`, and never the endpoint packages' `/var/lib/grdr`, which would make the node and the endpoint one cloned device.
  - Set `daemonset.clusterUid` to the uid of the `kube-system` namespace (`kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'`); every pod event carries it as the cluster uid.
  - To load the kernel sensor, set `daemonset.kernelObject.path=/usr/lib/grdr/grdr-kernel-object.o` and `daemonset.kernelObject.manifestPublicKey` to the release key that signed it. Without it, or when the object does not load, the node runs the procfs sensor; the pod listing and the gVisor consumer run either way.
  - Set `daemonset.hostNetwork=true` to see the traffic of host-network pods. Network policies do not apply to a host-network pod, and the sensor then shares the node's network namespace: its loopback listeners are reachable from every host-network pod on the node, and the DNS interposer may only listen on a loopback address (the chart refuses any other).
  - For `runsc` (gVisor) nodes, set `daemonset.seccheck.enabled=true` (it needs `daemonset.mountCriSocket`). The socket is `<daemonset.seccheck.hostDir>/seccheck/seccheck.sock` on each node (`/run/grdr/seccheck/seccheck.sock` by default); name it as the `remote` sink endpoint in the runsc pod-init config.
    - Send only the `container/start`, `sentry/execve`, `syscall/openat` and `syscall/connect` points, with the `container_id`, `time`, `thread_id`, `thread_group_id`, `cwd` and `process_name` context fields. A point without its container id or thread is counted as `seccheck_unattributed`; a sandbox clock more than the ingest skew window away from the node is replaced by the time the point arrived.
    - The sensor binds each connection to its pod: the peer must run one of `daemonset.seccheck.peerExecutables` (`runsc`) and sit in a pod cgroup, and it may only speak for containers the runtime lists in that pod. Points of other pods are dropped and counted. Only agent pods are collected: pods with an `agents.x-k8s.io` annotation or the `sidecar.sandboxTemplateConfigMap.agentSandboxLabelKey` label. The chart adds `CAP_SYS_PTRACE` so the sensor can read the peer's executable.
    - runsc connects once, when a sandbox starts, and does not reconnect. With the default `ignore_setup_error=false` in the sink config a sandbox fails to start while the socket is absent, for example during a DaemonSet rolling update; with `ignore_setup_error=true` it starts without telemetry. Either way, every pod of `daemonset.seccheck.runtimeHandlers` without a live stream (started before the sensor, or refused at the 128-connection bound) is reported as `seccheck_unconnected` until it is restarted.
  - The sidecar template adds the sensor as a native sidecar (an init container with `restartPolicy: Always`), so it starts before the agent container and stops after it.

## Use it

Render a chart to check your values:

```sh
helm template grdr deploy/helm/grdr-server \
  --set publicUrl=https://grdr.example.internal \
  --set existingSecret=<server secret> \
  --set secrets.tlsExistingSecret=<console TLS secret> \
  --set operator.tlsExistingSecret=<operator TLS secret>
```

Create the Secrets in the cluster first. The server Secret holds three distinct values under these keys: `api-token` (Console sign-in), `enroll-token` (the secret machines use to join) and `operator-token` (Operator plane sign-in, needed while `operator.enabled` is true). The single server pod reads all three from one Secret today; a future per-plane pod split will separate Operator credentials. Never reuse this Secret for `grdr-node-sensor`'s `server.enrollExistingSecret`: give node sensors a separate Secret containing only `enroll-token`. The chart maps each key to the variable the server reads. A chart from a release already carries the image digest; with a chart from the source tree, add `--set image.digest=sha256:<digest of your image from release-manifest.json>`.

For `ha` and `distributed`, also set `profile`, `storage.database.existingSecret` and where the server may connect (`networkPolicy.allowEgressNamespaces` or `networkPolicy.allowEgressCidrs`). Put the application DSN in the database Secret's `database-url` key, the migration owner DSN in its `migration-url` key and the DSN of the `grdr_operator` login in its `operator-url` key (`storage.database.operatorUrlKey`). Only `grdr_operator` may read or write the Operator Plane's records; the schema step creates the role without a login when it is missing and removes every other role's grant on them. Give the application role read access to the migration ledger and the privileges required for the application tables.

The chart can use each Ingress TLS Secret as its HTTPS backend identity when a separate backend Secret is omitted. For an enabled Ingress, set `ingress.proxyTlsExistingSecret` or `operator.ingress.proxyTlsExistingSecret` to a Secret containing `ca.crt` for the corresponding backend identity. The backend certificate must cover that Ingress hostname. The chart configures ingress-nginx to verify the backend name and CA over TLS 1.3. With another controller, configure equivalent backend verification or use the chart's Services with your own routes.

For Operator client authentication, set `operator.clientCA.existingSecret` to a Secret containing `ca.crt`. With an Operator Ingress, add a client certificate and key (`tls.crt` and `tls.key`) issued by that CA to `operator.ingress.proxyTlsExistingSecret`. The controller authenticates each client and applies the source allow-list. It presents its own certificate to the Operator listener. Add the controller's namespace to `operator.ingress.allowNamespaces`. For direct Operator Service access, keep the Ingress disabled and use port forwarding with your own client certificate. TLS Secrets and the Operator client CA are mounted with `subPath` so their parent directories stay non-world-writable; rotating them requires restarting the server pod (`kubectl rollout restart`).

The three DSNs must use the same host, database and default schema, each with a different role. The init container verifies the target before applying migrations.

For HA and Distributed, create the outbox Secret with a data entry named `key` containing a random 32-byte key. The chart uses `<release>-outbox` by default. Set `secrets.outboxExistingSecret` to use a different Secret. The `schema` init container applies additive migrations before replicas start. Give the runtime role read access to `schema_migrations`, `USAGE` and `SELECT` on sequences (`grdr_job_fence`), and `SELECT, INSERT` on `grdr_delivery_key`.

To check every chart and the cases that must fail, run `node scripts/verify-deploy-artifacts.mjs`.

## Release digest

The release pushes both charts to `oci://ghcr.io/416rehman/charts` with their image digest set, so `helm install grdr oci://ghcr.io/416rehman/charts/grdr-server --version <version>` needs no `image.digest`. `python3 -I -B deploy/release/release_tools.py stamp-chart-digests --records-dir <records>` writes each chart's `image.digest` and `global.imageRegistry` from the image records of the release (the charts and images are listed in `deploy/release/components.toml`). It changes no chart unless every digest is present and valid. The release runs it before `helm package`.

## Status

Metrics are disabled in the chart values; they stay off until the server exposes a metrics listener, which it does not do yet.

## Related

- [`../terraform`](../terraform/): modules that install the server chart with cloud resources.
- [`../docker`](../docker/): the images.
