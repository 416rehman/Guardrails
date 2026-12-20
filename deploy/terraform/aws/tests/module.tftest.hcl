mock_provider "aws" {}
mock_provider "helm" {}
mock_provider "kubernetes" {}
mock_provider "random" {}
mock_provider "tls" {}

run "valid_ha_defaults" {
  command = plan

  variables {
    ingress_host        = "grdr.example.invalid"
    operator_host       = "ops.grdr.example.invalid"
    server_image_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  assert {
    condition     = var.postgresql_version == "18"
    error_message = "Default PostgreSQL version must remain 18."
  }

  assert {
    condition     = aws_db_instance.this.publicly_accessible == false
    error_message = "PostgreSQL RDS must never be publicly accessible."
  }

  assert {
    condition     = aws_db_instance.this.manage_master_user_password == true
    error_message = "RDS must keep AWS-managed master password in Secrets Manager."
  }

  assert {
    condition     = aws_s3_bucket_object_lock_configuration.backup[0].rule[0].default_retention[0].mode == "COMPLIANCE"
    error_message = "Backup S3 bucket must use COMPLIANCE object lock."
  }

  assert {
    condition     = aws_s3_bucket_public_access_block.data.block_public_policy == true
    error_message = "Lake S3 bucket must block all public access."
  }

  assert {
    condition     = aws_s3_bucket_policy.data_tls.bucket == aws_s3_bucket.data.id && aws_s3_bucket_policy.backup_tls[0].bucket == aws_s3_bucket.backup[0].id
    error_message = "Both S3 buckets must enforce TLS-only transport policies."
  }

  assert {
    condition     = module.server.helm_chart_repository == "oci://ghcr.io/416rehman/charts" && module.server.helm_chart == "grdr-server"
    error_message = "Default chart source must be the published OCI chart."
  }

  assert {
    condition     = contains(module.server.created_secret_names, module.server.server_secret_name) && contains(module.server.created_secret_names, module.server.console_tls_secret_name) && contains(module.server.created_secret_names, module.server.operator_tls_secret_name)
    error_message = "Module must create the server and TLS Secrets when none are supplied."
  }

  assert {
    condition     = module.server.console_url == "https://grdr.example.invalid" && module.server.operator_url == "https://ops.grdr.example.invalid" && module.server.enrolment_file_locations.linux == "/etc/grdr/install.toml"
    error_message = "Outputs must expose console URL, operator URL and enrolment file locations."
  }

  assert {
    condition     = module.server.database_secret_created == false && module.server.database_roles_job_created == false
    error_message = "Database Secret and role Job must not be created when database_owner_password is null."
  }
}

run "database_secret_created_with_owner_password" {
  command = plan

  variables {
    ingress_host            = "grdr.example.invalid"
    operator_host           = "ops.grdr.example.invalid"
    database_owner_password = "example-only-password-never-used"
    server_image_digest     = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  assert {
    condition     = contains(module.server.database_secret_keys, "database-url") && contains(module.server.database_secret_keys, "migration-url") && contains(module.server.database_secret_keys, "operator-url")
    error_message = "Generated database Secret must carry database-url, migration-url and operator-url."
  }

  assert {
    condition     = module.server.database_roles_job_created == true
    error_message = "Module must create the database-roles Job when managing the database Secret."
  }
}

run "cross_account_backup_and_local_chart_override" {
  command = plan

  variables {
    ingress_host             = "grdr.example.invalid"
    operator_host            = "ops.grdr.example.invalid"
    backup_bucket_name       = "partner-account-grdr-backups"
    backup_kms_key_arn       = "arn:aws:kms:us-east-1:222222222222:key/11111111-2222-3333-4444-555555555555"
    helm_chart_path          = "../../helm/grdr-server"
    database_existing_secret = "external-grdr-db"
    server_image_digest      = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  assert {
    condition     = length(aws_s3_bucket.backup) == 0 && local.backup_bucket_name == "partner-account-grdr-backups"
    error_message = "Cross-account backup_bucket_name must skip creating a local backup bucket."
  }

  assert {
    condition     = contains(local.kms_key_arns, var.backup_kms_key_arn)
    error_message = "External backup KMS key ARN must be granted to the server IAM role."
  }

  assert {
    condition     = module.server.helm_chart_repository == null && module.server.helm_chart == "../../helm/grdr-server" && module.server.database_secret_name == "external-grdr-db"
    error_message = "Local chart and existing database Secret overrides must flow through to the server module."
  }
}

run "reject_wildcard_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["0.0.0.0/0"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_same_operator_host_d70" {
  command = plan

  variables {
    ingress_host        = "shared.example.invalid"
    operator_host       = "shared.example.invalid"
    server_image_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [module.server.helm_release.grdr_server]
}

run "reject_empty_server_secret" {
  command = plan

  variables {
    ingress_host           = "grdr.example.invalid"
    operator_host          = "ops.grdr.example.invalid"
    server_existing_secret = ""
    server_image_digest    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.server_existing_secret]
}

run "reject_case_normalized_operator_host_d70" {
  command = plan

  variables {
    ingress_host        = "Shared.Example.Invalid."
    operator_host       = "shared.example.invalid"
    server_image_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [module.server.helm_release.grdr_server]
}

run "reject_imds_supernet_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["169.252.0.0/14"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_expanded_ipv6_wildcard_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["0000::/0"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_v4_mapped_hex_imds_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["::ffff:a9fe:a9fe/128"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_169_supernet_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["128.0.0.0/2"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_169_supernet_db_cidr" {
  command = plan

  variables {
    ingress_host           = "grdr.example.invalid"
    operator_host          = "ops.grdr.example.invalid"
    db_allowed_cidr_blocks = ["169.128.0.0/9"]
    server_image_digest    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.db_allowed_cidr_blocks]
}

run "reject_fd00_supernet_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["fd00:e00::/24"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_fe00_supernet_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["fe00::/8"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_v4_mapped_supernet_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["0:0:0:0:0:8000:0:0/81"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_loopback_ipv6_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["::1/128"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_loopback_ipv6_expanded_operator_cidr" {
  command = plan

  variables {
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["::0:1/128"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}
