# compose

Docker Compose files for trying Guardrails on one machine.

## Who uses it

Operators evaluating the server and developers testing a full stack locally.

## Files

- `embedded.yml`: one `grdr-server` container using the `embedded` profile (SQLite and local files in a volume). The Console is on `127.0.0.1:8787` and the Operator plane on `127.0.0.1:44444`. The container runs as a non-root user with a read-only root file system and all Linux capabilities dropped, and its health check runs `grdr server preflight`.
- `ha.yml`: a larger set on one host for evaluation: PostgreSQL 18, a SeaweedFS object store and two server containers (`grdr-server-1`, `grdr-server-2`) in the `ha` profile. It needs TLS for PostgreSQL. The file says plainly that real high availability belongs on Kubernetes or highly available virtual machines.

## Use it

The files refuse to start unless you set the tokens they need. Set each to a long random value of your own.

Embedded:

```sh
export GRDR_API_TOKEN=<console token>
export GRDR_OPERATOR_TOKEN=<operator token>
export GRDR_ENROLL_TOKEN=<enrolment token>
docker compose -f deploy/compose/embedded.yml up --build
```

The `ha` file needs `GRDR_PUBLIC_URL` set to the shared HTTPS Console origin exposed by your reverse proxy. It also needs `GRDR_POSTGRES_DSN` (with `sslmode=verify-full`), `GRDR_POSTGRES_PASSWORD`, and the files named by `GRDR_CA_CERT_FILE`, `GRDR_PG_TLS_CERT_FILE` and `GRDR_PG_TLS_KEY_FILE`.
Set `GRDR_OUTBOX_KEY_FILE` to a root-owned 32-byte key file readable by the server container's
group `65532`. Both replicas mount this file. Run database migrations separately with the schema
owner DSN before starting replicas with the serving DSN.

## Related

- [`docker`](../docker/): the image they build.
- [`helm`](../helm/): the production route on Kubernetes.
