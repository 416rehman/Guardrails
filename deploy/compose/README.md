# compose

Docker Compose files for trying Guardrails on one machine.

## Who uses it

Operators evaluating the server and developers testing a full stack locally.

## Files

- `embedded.yml` uses SQLite and local files in a volume. The Console publishes HTTPS on `0.0.0.0:8443`. Set `GRDR_HTTPS_PUBLISH_ADDRESS` to bind a specific host address or `GRDR_HTTPS_PORT` to publish a different port. The Operator Plane is published only on host loopback at `https://localhost:44444`. The container runs as a non-root user with a read-only root file system and all Linux capabilities dropped.
- `embedded.ci.yml`: an override the `images` workflow adds to `embedded.yml` to publish the `/livez` and `/readyz` listener on host loopback. It is not part of a customer setup.
- `ha.yml`: a larger set on one host for evaluation: PostgreSQL 18, a SeaweedFS object store and one server container (`grdr-server`) in the `ha` profile. It runs one server because `ha` replicas do not share all their state yet ([server profiles](../../docs/product/operate/server-profiles.md#server-replicas)). It needs TLS for PostgreSQL. The bundled SeaweedFS serves plain HTTP on the internal network, so leave `GRDR_OBJECT_STORE_ENDPOINT` and `GRDR_OBJECT_STORE_BUCKET` empty: the `ha` profile refuses an `http://` object-store endpoint, and the server keeps lake data in `GRDR_OBJECT_STORE_DIR` (a lake directory and a lake bucket are alternatives). The file says plainly that real high availability belongs on Kubernetes or highly available virtual machines.

## Release files

Each release attaches `embedded` and `ha` as `grdr-<version>-embedded.compose.yml` and `grdr-<version>-ha.compose.yml`. They are these files with the `build:` block removed and `image:` set to the signed server image of that release, pinned by digest, so `docker compose -f grdr-<version>-embedded.compose.yml up -d` pulls it and builds nothing. Setting `GRDR_SERVER_IMAGE` still replaces the image, for example to use a mirror.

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

The `ha` file requires `GRDR_PUBLIC_URL` set to the shared HTTPS Console origin, `GRDR_OPERATOR_HOST` set to the HTTPS Operator hostname, and three distinct tokens in `GRDR_API_TOKEN`, `GRDR_OPERATOR_TOKEN` and `GRDR_ENROLL_TOKEN`. Set `GRDR_CONSOLE_TLS_DIR` and `GRDR_OPERATOR_TLS_DIR` to directories containing the PEM certificate chain (`tls.crt`) and private key (`tls.key`) for each listener. It also needs `GRDR_POSTGRES_PASSWORD`, `GRDR_OUTBOX_KEY_FILE` (a root-owned 32-byte key file readable by group `65532`), and the files named by `GRDR_CA_CERT_FILE`, `GRDR_PG_TLS_CERT_FILE` and `GRDR_PG_TLS_KEY_FILE`. It also needs `GRDR_OPERATOR_POSTGRES_DSN`, the login of the `grdr_operator` role that alone may read and write the Operator Plane's records. Use `sslmode=verify-full` in `GRDR_SCHEMA_POSTGRES_DSN` (the migration owner), `GRDR_POSTGRES_DSN` (the application role) and `GRDR_OPERATOR_POSTGRES_DSN`.

For a fresh local database, bring up the `postgres` service first and provision the application login. As the migration owner, grant it default table and sequence privileges before running `docker compose -f deploy/compose/ha.yml up --build`. The `grdr-schema` service completes before the server starts. The migration ledger accepts changes only from the owner, and `grdr_delivery_key` / `grdr_job_fence` revoke write privileges on creation.

The three DSNs must select the same host, database and default schema, with a different role in each. The schema service checks the migration and application connections before applying changes, and the server refuses to start when the operator login holds anything but the Operator Plane's table, or when the application role holds that table. Earlier Compose files mounted the named volume outside the active PostgreSQL 18 data directory. Before replacing an existing PostgreSQL container from one of those files, take a logical backup from that container. Restore it to the PostgreSQL service using the corrected mount at `/var/lib/postgresql` before starting the schema service and the server.

For a runtime login named `grdr_runtime`, the migration owner can configure the grants as follows.

```sql
GRANT CONNECT ON DATABASE grdr TO grdr_runtime;
GRANT USAGE ON SCHEMA public TO grdr_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO grdr_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO grdr_runtime;
```

Create the operator login before the schema service runs, for example `CREATE ROLE grdr_operator LOGIN PASSWORD '<secret>';`. The schema service creates the role without a login when it is missing (the migration owner then needs `CREATEROLE`), grants it the Operator Plane's table and nothing else, and removes every other role's grant on that table, including the default privileges above.

## Related

- [`docker`](../docker/): the image they build.
- [`helm`](../helm/): the production route on Kubernetes.
