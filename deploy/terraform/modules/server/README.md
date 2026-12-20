# modules/server

Shared Terraform module invoked by `deploy/terraform/aws`, `deploy/terraform/azure`, and `deploy/terraform/gcp` to create the Guardrails server namespace, Secrets, backend TLS certificates, optional PostgreSQL role Job, and Helm release.

## What it creates

- `kubernetes_namespace_v1.this` labeled for the `restricted` Pod Security Standard.
- `kubernetes_secret_v1.server` (unless `server_existing_secret` is set) holding `api-token`, `enroll-token`, `operator-token`, and 32-byte binary `key` (outbox).
- When `database_existing_secret` is null and `database_owner_password` is provided:
  - `kubernetes_secret_v1.database` holding only `database-url` (`grdr_runtime`), `migration-url` (owner), and `operator-url` (`grdr_operator`) with `sslmode=verify-full`.
  - `kubernetes_secret_v1.database_roles` holding the Job credentials separately from the server Secret.
  - `kubernetes_job_v1.database_roles` running `psql` with `\getenv` under `PGSSLMODE=verify-full` (and optional `database_ca_cert_pem`).
- Private ECDSA P-384 CA (`<name_prefix>-backend-ca`) and leaf TLS Secrets for any plane without supplied TLS Secrets.
- `helm_release.grdr_server` using `chart_repository` (`oci://ghcr.io/416rehman/charts`) and `chart_version` by default, or `helm_chart_path` when overridden.

## Usage rules

- Never supply `server_secret_name` as `grdr-node-sensor`'s `server.enrollExistingSecret`; create a separate Secret with only `enroll-token` for sensors.
- Leave `database_owner_password = null` whenever you sync DSNs from a cloud secret manager via External Secrets Operator or the Secrets Store CSI driver.
- Keep `database_roles_image` in step with `deploy/compose/ha.yml`.
