// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

output "namespace" {
  value       = kubernetes_namespace_v1.this.metadata[0].name
  description = "Namespace hosting the Guardrails server and its Secrets."
}

output "helm_release_name" {
  value       = helm_release.grdr_server.name
  description = "Deployed grdr-server Helm release name."
}

output "helm_chart_repository" {
  value       = helm_release.grdr_server.repository
  description = "OCI repository used for the grdr-server chart (null when helm_chart_path is set)."
}

output "helm_chart" {
  value       = helm_release.grdr_server.chart
  description = "Chart name or local path passed to Helm."
}

output "server_secret_name" {
  value       = local.server_secret_name
  description = "Secret holding api-token, enroll-token, operator-token and key (outbox)."
}

output "database_secret_name" {
  value       = local.database_secret_name
  description = "Secret holding database-url, migration-url and operator-url."
}

output "database_secret_mode" {
  value       = local.database_secret_mode
  description = "How database_secret_name is populated: existing_secret, module_managed, or external_csi_or_eso_required."
}

output "console_tls_secret_name" {
  value       = local.console_tls_secret_name
  description = "TLS Secret serving the Console and API host."
}

output "operator_tls_secret_name" {
  value       = local.operator_tls_secret_name
  description = "TLS Secret serving the Operator host."
}

output "console_proxy_tls_secret_name" {
  value       = local.console_proxy_secret
  description = "Secret containing ca.crt for Console backend TLS verification."
}

output "operator_proxy_tls_secret_name" {
  value       = local.operator_proxy_secret
  description = "Secret containing ca.crt for Operator backend TLS verification."
}

output "console_url" {
  value       = local.console_url
  description = "HTTPS origin of the Console and API."
}

output "operator_url" {
  value       = local.operator_url
  description = "HTTPS origin of the isolated Operator plane (D-70)."
}

output "enrolment_file_locations" {
  value       = local.enrolment_file_locations
  description = "Endpoint install.toml locations read by grdr install apply."
}

output "database_secret_created" {
  value       = local.create_database_secret
  description = "Whether this module created the database Secret."
}

output "database_secret_keys" {
  value       = local.create_database_secret ? keys(kubernetes_secret_v1.database[0].data) : []
  description = "Keys present in the database Secret created by this module."
}

output "database_roles_job_created" {
  value       = local.create_database_secret
  description = "Whether this module created the database-roles Job."
}

output "created_secret_names" {
  value = compact([
    local.create_server_secret ? kubernetes_secret_v1.server[0].metadata[0].name : "",
    local.create_database_secret ? kubernetes_secret_v1.database[0].metadata[0].name : "",
    local.create_console_tls ? kubernetes_secret_v1.console_tls[0].metadata[0].name : "",
    local.create_operator_tls ? kubernetes_secret_v1.operator_tls[0].metadata[0].name : "",
    local.create_backend_ca ? kubernetes_secret_v1.backend_ca[0].metadata[0].name : "",
  ])
  description = "Kubernetes Secrets created by this module."
}
