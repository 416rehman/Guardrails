// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

output "resource_group_name" {
  value       = local.rg_name
  description = "Resource group holding Guardrails ADR resources."
}

output "postgres_fqdn" {
  value       = azurerm_postgresql_flexible_server.this.fqdn
  description = "Private FQDN for PostgreSQL 18 Flexible Server."
}

output "storage_account_name" {
  value       = azurerm_storage_account.this.name
  description = "Versioned private Azure Blob Storage account."
}

output "backup_container_name" {
  value       = local.backup_container_name
  description = "Immutable Azure Blob backup container name (created or external)."
}

output "backup_storage_account_endpoint" {
  value       = coalesce(var.backup_storage_account_endpoint, azurerm_storage_account.this.primary_blob_endpoint)
  description = "Blob endpoint hosting the backup container (exported only; not passed into helm_release.grdr_server)."
}

output "key_vault_uri" {
  value       = azurerm_key_vault.this.vault_uri
  description = "Azure Key Vault URI."
}

output "key_vault_key_id" {
  value       = azurerm_key_vault_key.cmk.id
  description = "Azure Key Vault customer-managed key ID."
}

output "workload_identity_client_id" {
  value       = azurerm_user_assigned_identity.server.client_id
  description = "User-assigned managed identity client id for AKS Workload Identity."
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
