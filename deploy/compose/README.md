# compose

Docker Compose files for trying Guardrails on one machine.

## Who uses it

Operators evaluating the server and developers testing a full stack locally.

## Files

- `embedded.yml` uses SQLite and local files in a volume. The Console publishes HTTPS on `0.0.0.0:8443`. Set `GRDR_HTTPS_PUBLISH_ADDRESS` to bind a specific host address or `GRDR_HTTPS_PORT` to publish a different port. The Operator Plane is published only on host loopback at `https://localhost:44444`. The container runs as a non-root user with a read-only root file system and all Linux capabilities dropped.
- `ha.yml`: a larger set on one host for evaluation: PostgreSQL 18, a SeaweedFS object store and two server containers (`grdr-server-1`, `grdr-server-2`) in the `ha` profile. It needs TLS for PostgreSQL. The file says plainly that real high availability belongs on Kubernetes or highly available virtual machines.

## Use it

For an embedded installation, replace the example name with the address machines use to reach the Console. If you override the published port, include it in `--server-origin`. Run setup once per volume.

```sh
docker compose -f deploy/compose/embedded.yml build
docker compose -f deploy/compose/embedded.yml run --rm --no-deps \
  --entrypoint /usr/local/bin/grdr grdr-server server init --tls private-ca \
  --server-origin https://guardrails.example.com:8443 --operator-bind 0.0.0.0:44444
docker compose -f deploy/compose/embedded.yml up -d --wait
```

The setup command prints the path to `enrol.toml` in the volume. Copy it out with `docker compose -f deploy/compose/embedded.yml cp grdr-server:<printed-path> ./enrol.toml`. Restrict access to this file and use a trusted channel to give each machine a copy. Each copy contains the credential and the CA used by `grdr join` for the configured Console origin.

For a mounted certificate, add read-only certificate directory mounts to the service and use `server init --tls mounted` with the paths inside the container. See the [server setup options](../../programs/grdr-server/README.md).

The `ha` file requires `GRDR_PUBLIC_URL` set to the shared HTTPS Console origin and three distinct tokens in `GRDR_API_TOKEN`, `GRDR_OPERATOR_TOKEN` and `GRDR_ENROLL_TOKEN`. Set `GRDR_CONSOLE_TLS_DIR` and `GRDR_OPERATOR_TLS_DIR` to directories containing the PEM certificate chain (`tls.crt`) and private key (`tls.key`) for each listener. Set `GRDR_POSTGRES_DSN` with `sslmode=verify-full`, `GRDR_POSTGRES_PASSWORD`, and the files named by `GRDR_CA_CERT_FILE`, `GRDR_PG_TLS_CERT_FILE`, `GRDR_PG_TLS_KEY_FILE`, and `GRDR_OUTBOX_KEY_FILE` (a root-owned 32-byte key file readable by group `65532`). Run database migrations separately with the schema owner DSN before starting replicas with the serving DSN.

## Related

- [`docker`](../docker/): the image they build.
- [`helm`](../helm/): the production route on Kubernetes.
