# modules/server

Shared Terraform module invoked by `deploy/terraform/aws`, `deploy/terraform/azure`, and `deploy/terraform/gcp` to create the Guardrails server namespace, Secrets, backend TLS certificates, optional PostgreSQL role Job, and Helm release.

## What it creates

- `kubernetes_namespace_v1.this` labeled for the `restricted` Pod Security Standard.
- `kubernetes_secret_v1.server` (unless `server_existing_secret` is set) holding `api-token`, `enroll-token`, `operator-token`, and 32-byte binary `key` (outbox).
- When `database_existing_secret` is null and `database_owner_password` is provided:
  - `kubernetes_secret_v1.database` holding only `database-url` (`grdr_runtime`), `migration-url` (owner), and `operator-url` (`grdr_operator`) with `sslmode=verify-full` (IPv6 hosts are bracketed).
  - `kubernetes_secret_v1.database_roles` holding the Job credentials separately from the server Secret.
  - `kubernetes_job_v1.database_roles` running `psql` with `\getenv` under `PGSSLMODE=verify-full` (and optional `database_ca_cert_pem`), with `automount_service_account_token = false` and `ttl_seconds_after_finished = 300`.
- Private ECDSA P-384 CA (`<name_prefix>-backend-ca`) and leaf TLS Secrets (`digital_signature` and `server_auth` only; no `key_encipherment`) for any plane without supplied TLS Secrets. The generated `console_tls` Secret is also bound to `ingress.tls.secretName`.
- `helm_release.grdr_server` using `chart_repository` (`oci://ghcr.io/416rehman/charts`) and `chart_version` by default (pin `chart_version` for repeatable applies; OCI chart publishing is tracked in `#1361`), or `helm_chart_path` when overridden.

## Usage rules

- Never supply `server_secret_name` as `grdr-node-sensor`'s `server.enrollExistingSecret`; create a separate Secret with only `enroll-token` for sensors.
- `kubernetes_secret_v1.server` currently bundles `api-token`, `enroll-token`, `operator-token`, and the outbox `key` into one Secret per `#479` Scope 1; a future outbox-key/realm split will narrow blast radius further.
- Leave `database_owner_password = null` whenever you sync DSNs from a cloud secret manager via External Secrets Operator or the Secrets Store CSI driver.
- `kubernetes_secret_v1.database_roles` persists in the namespace after the Job TTL expires so Terraform stays drift-free; delete/rotate it only by rotating credentials through Terraform or switching to `database_existing_secret`.
- `database_operator_username` must stay `grdr_operator` to match `crates/grdr-rel-postgres/src/migrations.rs`.
- `tls_private_key` writes generated private keys in plaintext to Terraform state; use encrypted remote state or supply `ingress_tls_secret_name` / `operator_tls_secret_name` (and their `*_proxy_tls_secret_name` CA Secrets) externally.
- Supply `operator_proxy_tls_secret_name` whenever `operator_client_ca_existing_secret` is set so ingress verifies the Operator backend CA explicitly.
- Coordination note: PR `#1352` (open) updates chart `existingSecret` and `networkPolicy.allowEgressCidrs`; reconcile `helm.tf` once `#1352` merges.
- Keep `database_roles_image` in step with `deploy/compose/ha.yml`.
