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

Set `GRDR_PUBLIC_URL` to the shared HTTPS Console origin exposed by your reverse proxy. The `ha` file also needs `GRDR_POSTGRES_PASSWORD`, `GRDR_OUTBOX_KEY_FILE` (a root-owned 32-byte key file readable by group `65532`), and the files named by `GRDR_CA_CERT_FILE`, `GRDR_PG_TLS_CERT_FILE` and `GRDR_PG_TLS_KEY_FILE`. Use `sslmode=verify-full` in both `GRDR_SCHEMA_POSTGRES_DSN` (the migration owner) and `GRDR_POSTGRES_DSN` (the application role).

For a fresh local database, bring up the `postgres` service first and provision the application login. As the migration owner, grant it default table and sequence privileges before running `docker compose -f deploy/compose/ha.yml up --build`. The `grdr-schema` service completes before the replicas start. The migration ledger accepts changes only from the owner, and `grdr_delivery_key` / `grdr_job_fence` revoke write privileges on creation.

The two DSNs must select the same host, database and default schema. The schema service checks both connections before applying changes. Earlier Compose files mounted the named volume outside the active PostgreSQL 18 data directory. Before replacing an existing PostgreSQL container from one of those files, take a logical backup from that container. Restore it to the PostgreSQL service using the corrected mount at `/var/lib/postgresql` before starting the schema service and replicas.

For a runtime login named `grdr_runtime`, the migration owner can configure the grants as follows.

```sql
GRANT CONNECT ON DATABASE grdr TO grdr_runtime;
GRANT USAGE ON SCHEMA public TO grdr_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO grdr_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO grdr_runtime;
```

## Related

- [`docker`](../docker/): the image they build.
- [`helm`](../helm/): the production route on Kubernetes.
