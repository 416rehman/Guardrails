// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

output "network_self_link" {
  value       = local.network_self_link
  description = "VPC network self_link hosting Cloud SQL and GKE workloads."
}

output "postgres_connection_name" {
  value       = google_sql_database_instance.this.connection_name
  description = "Cloud SQL PostgreSQL 18 instance connection name."
}

output "data_bucket_name" {
  value       = google_storage_bucket.data.name
  description = "Encrypted versioned GCS lake bucket."
}

output "backup_bucket_name" {
  value       = local.backup_bucket_name
  description = "Retention-locked GCS backup bucket (created or external cross-project)."
}

output "kms_crypto_key_id" {
  value       = google_kms_crypto_key.this.id
  description = "Cloud KMS crypto key resource id."
}

output "workload_identity_service_account" {
  value       = google_service_account.server.email
  description = "GCP service account bound via Workload Identity Federation."
}

output "operator_host" {
  value       = var.operator_host
  description = "Isolated D-70 operator hostname."
}

output "console_url" {
  value       = module.server.console_url
  description = "HTTPS origin of the Console and API."
}

output "operator_url" {
  value       = module.server.operator_url
  description = "HTTPS origin of the isolated Operator plane (D-70)."
}

output "enrolment_file_locations" {
  value       = module.server.enrolment_file_locations
  description = "Endpoint install.toml locations read by grdr install apply."
}

output "server_secret_name" {
  value       = module.server.server_secret_name
  description = "Kubernetes Secret holding api-token, enroll-token, operator-token and key."
}

output "database_secret_name" {
  value       = module.server.database_secret_name
  description = "Kubernetes Secret holding database-url, migration-url and operator-url."
}

output "helm_release_name" {
  value       = module.server.helm_release_name
  description = "Deployed grdr-server Helm release name."
}
