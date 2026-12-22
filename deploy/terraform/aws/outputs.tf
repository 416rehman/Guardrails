// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

output "vpc_id" {
  value       = local.vpc_id
  description = "VPC hosting PostgreSQL and private subnets."
}

output "postgres_endpoint" {
  value       = aws_db_instance.this.endpoint
  description = "PostgreSQL 18 Multi-AZ writer endpoint."
}

output "database_master_user_secret_arn" {
  value       = aws_db_instance.this.master_user_secret[0].secret_arn
  description = "Secrets Manager ARN holding the RDS-managed migration owner password."
}

output "data_bucket_name" {
  value       = aws_s3_bucket.data.id
  description = "Primary encrypted versioned S3 lake bucket."
}

output "backup_bucket_name" {
  value       = local.backup_bucket_name
  description = "Object-locked S3 backup bucket (created or external cross-account)."
}

output "kms_key_arn" {
  value       = local.kms_key_arn
  description = "KMS key ARN protecting storage and envelope keys."
}

output "workload_identity_role_arn" {
  value       = aws_iam_role.server.arn
  description = "IAM role bound via EKS Pod Identity."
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
