# terraform

Terraform modules that prepare a cloud account for a Guardrails server and install the published `grdr-server` Helm chart (`oci://ghcr.io/416rehman/charts`) on an existing Kubernetes cluster.

## Who uses it

Platform teams deploying the `ha` or `distributed` server profile on AWS, Azure or Google Cloud.

## Modules

| Module | What it creates |
| --- | --- |
| [`aws`](aws/) | A VPC (or uses yours), PostgreSQL 18 on RDS with Secrets Manager master password, encrypted versioned S3 lake bucket, optional COMPLIANCE object-locked backup bucket (or external cross-account bucket), rotating KMS key, EKS Pod Identity IAM role, and `modules/server` |
| [`azure`](azure/) | A resource group and VNet, PostgreSQL 18 Flexible Server with Entra AD auth and optional geo-redundant backup CMK, private Blob storage account with CMK and locked backup container (or external container), Key Vault, federated managed identity, and `modules/server` |
| [`gcp`](gcp/) | A VPC with Private Services Access peering (or uses yours), Cloud SQL PostgreSQL 18, versioned GCS lake bucket, retention-locked GCS backup bucket (without conflicting object versioning, or external/cross-project bucket), Cloud KMS key, Workload Identity service account, and `modules/server` |
| [`modules/server`](modules/server/) | Restricted namespace, generated server Secret (`api-token`, `enroll-token`, `operator-token`, `key`), optional 3-role database Secret and `database-roles` Job, private ECDSA P-384 CA and Console/Operator TLS Secrets, and the `helm_release` defaulting to the published OCI chart |

Each cloud module exports `console_url`, `operator_url`, `enrolment_file_locations`, `server_secret_name`, `database_secret_name`, database endpoint, bucket/container names, KMS key ID/ARN/URI, and workload identity outputs. The Console and Operator host names must differ (D-70).

## Use it

```sh
cd deploy/terraform/aws
terraform init
terraform plan
```

Read `variables.tf` in each module for the full list of inputs and defaults. By default the modules install the published OCI chart (`chart_repository = "oci://ghcr.io/416rehman/charts"`, optional `chart_version`); set `helm_chart_path` to override with a local directory.

### Secrets and database wiring

- **Server and TLS Secrets:** Created automatically unless you supply `server_existing_secret`, `ingress_tls_secret_name` (with `ingress_proxy_tls_secret_name`) or `operator_tls_secret_name` (with `operator_proxy_tls_secret_name`). Never reuse `server_secret_name` for `grdr-node-sensor`'s `enrollExistingSecret`, because it also carries `api-token`, `operator-token` and the outbox key (keeping one Secret matches `#479` Scope 1; a future outbox-key split will isolate those credentials further). Note that generated `tls_private_key` material is stored in plaintext inside Terraform state, so enable encrypted state or bring external TLS Secrets.
- **Database Secret (`database-url`, `migration-url`, `operator-url`):**
  - Recommended: leave `database_owner_password = null` so cloud-managed passwords never enter Terraform state. Sync the three `sslmode=verify-full` DSNs (`grdr_runtime`, migration owner, `grdr_operator`) into `database_existing_secret` (or `<name_prefix>-database`) using External Secrets Operator or the Secrets Store CSI driver. On AWS, `database_master_user_secret_arn` points to the RDS-managed Secrets Manager secret. On Azure, Flexible Server stays Entra-only (`password_auth_enabled = false`), so leave `database_owner_password = null` unless password auth is enabled externally.
  - Optional: when password authentication is enabled on the database and you supply `database_owner_password`, `modules/server` generates passwords for `grdr_runtime` and `grdr_operator`, creates `<name_prefix>-database` (DSNs only) and `<name_prefix>-database-roles` (Job credentials only), and runs a `psql` Job using `\getenv` so passwords never appear in container `argv`. The Job sets `automount_service_account_token = false` and `ttl_seconds_after_finished = 300`; `<name_prefix>-database-roles` stays until rotated or destroyed by Terraform.

### Tests

Each cloud module has a native plan test in `tests/module.tftest.hcl`, and `modules/server/tests/server.tftest.hcl` exercises child preconditions directly:

```sh
terraform -chdir=deploy/terraform/aws init -backend=false && terraform -chdir=deploy/terraform/aws test
terraform -chdir=deploy/terraform/modules/server init -backend=false && terraform -chdir=deploy/terraform/modules/server test
```

## Limits

- The modules do not create the Kubernetes cluster.
- They need your own cloud account and credentials. Nothing is applied until you run `terraform apply`.
- The `grdr-server` Helm chart does not yet declare a `keys`/`kms` value in `values.schema.json` (and `grdr-keys` does not yet include an Azure Key Vault backend), so KMS key identifiers are exported as outputs rather than passed into `helm_release.grdr_server`.
- On Azure, `backup_storage_account_endpoint` is exported as an output only and is not wired into `helm_release.grdr_server`.
- Pin `chart_version` for repeatable applies; OCI chart publishing is tracked in `#1361`. PR `#1352` (still open) updates `existingSecret` and `networkPolicy.allowEgressCidrs` in `grdr-server`; reconcile `modules/server/helm.tf` once `#1352` merges.

## Related

- [`../helm/grdr-server`](../helm/grdr-server/): the chart they install.
- [Server profiles](../../docs/product/operate/server-profiles.md).
