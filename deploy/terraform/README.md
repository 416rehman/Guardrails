# terraform

Terraform modules that prepare a cloud account for a Guardrails server and install the server Helm chart on an existing Kubernetes cluster.

## Who uses it

Platform teams deploying the `ha` or `distributed` server profile on AWS, Azure or Google Cloud.

## Modules

| Module | What it creates |
| --- | --- |
| [`aws`](aws/) | A VPC (or uses yours), PostgreSQL on RDS, S3 buckets for the lake and for backups (versioned and encrypted, and the backup bucket has object lock), a KMS (key management) key, an IAM (access management) role for the workload through EKS Pod Identity, and the Helm release |
| [`azure`](azure/) | A resource group and network, PostgreSQL Flexible Server with a private endpoint, a storage account with customer-managed key and immutability, a Key Vault, a managed identity federated with the cluster, and the Helm release |
| [`gcp`](gcp/) | A network, Cloud SQL for PostgreSQL, Cloud Storage buckets, a KMS key ring and key, a service account for the workload, and the Helm release |

Each module takes variables for names, region, network, the server image digest and the Console and Operator host names, and has outputs for the database address, bucket names, key and the workload identity. The Console and Operator host names must differ.

## Use it

```sh
cd deploy/terraform/aws
terraform init
terraform plan
```

Read `variables.tf` in the module for the full list and defaults. Each module has a native test in `tests/module.tftest.hcl`; run it with `terraform test`.

Create the Console and Operator TLS Secrets and their backend trust Secrets in the release namespace. Set `ingress_proxy_tls_secret_name` and `operator_proxy_tls_secret_name` to the backend trust Secrets. For Operator client authentication, include the ingress controller's client certificate and key in the Operator backend trust Secret. See the [Helm setup](../helm/README.md).

## Limits

- The modules do not create the Kubernetes cluster.
- They need your own cloud account and credentials. Nothing is applied until you run `terraform apply`.

## Related

- [`../helm/grdr-server`](../helm/grdr-server/): the chart they install.
- [Server profiles](../../resources/docs/content/guides/server-profiles.md).
