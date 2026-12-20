mock_provider "google" {}
mock_provider "helm" {}
mock_provider "kubernetes" {}
mock_provider "random" {}
mock_provider "tls" {}

run "valid_ha_defaults" {
  command = plan

  variables {
    project_id          = "grdr-example-project"
    ingress_host        = "grdr.example.invalid"
    operator_host       = "ops.grdr.example.invalid"
    server_image_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  assert {
    condition     = var.postgresql_version == "POSTGRES_18"
    error_message = "Default Cloud SQL PostgreSQL version must remain POSTGRES_18."
  }

  assert {
    condition     = google_storage_bucket.data.public_access_prevention == "enforced"
    error_message = "GCS lake bucket must enforce public access prevention."
  }

  assert {
    condition     = google_storage_bucket.backup[0].retention_policy[0].is_locked == true && length(google_storage_bucket.backup[0].versioning) == 0
    error_message = "GCS backup bucket must lock its retention policy without enabling conflicting object versioning."
  }

  assert {
    condition     = length(google_compute_global_address.private_service_access) == 1 && length(google_service_networking_connection.private_vpc_connection) == 1
    error_message = "Private Services Access VPC peering must be created for Cloud SQL private IP."
  }

  assert {
    condition     = google_sql_database_instance.this.settings[0].ip_configuration[0].ipv4_enabled == false
    error_message = "Cloud SQL instance must disable public IPv4."
  }

  assert {
    condition     = google_service_account_iam_member.gke_wif.member == "serviceAccount:grdr-example-project.svc.id.goog[grdr-system/grdr-server]"
    error_message = "GCP WIF binding must be scoped strictly to the grdr-server KSA."
  }

  assert {
    condition     = google_storage_bucket_iam_member.backup_viewer.role == "roles/storage.objectViewer"
    error_message = "GCP backup bucket must grant objectViewer alongside objectCreator for restore drills."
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
}

run "cross_project_backup_and_existing_peering" {
  command = plan

  variables {
    project_id                        = "grdr-example-project"
    ingress_host                      = "grdr.example.invalid"
    operator_host                     = "ops.grdr.example.invalid"
    create_private_service_connection = false
    backup_bucket_name                = "partner-project-grdr-backups"
    backup_kms_key_id                 = "projects/partner-project/locations/us-central1/keyRings/grdr/cryptoKeys/backup"
    server_image_digest               = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  assert {
    condition     = length(google_storage_bucket.backup) == 0 && local.backup_bucket_name == "partner-project-grdr-backups" && length(google_kms_crypto_key_iam_member.server_backup_kms) == 1
    error_message = "External backup bucket must skip creation and grant KMS access for the supplied key."
  }

  assert {
    condition     = length(google_service_networking_connection.private_vpc_connection) == 0
    error_message = "Disabling create_private_service_connection must skip allocating a VPC peering range."
  }
}

run "reject_wildcard_operator_cidr" {
  command = plan

  variables {
    project_id           = "grdr-example-project"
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
    project_id          = "grdr-example-project"
    ingress_host        = "shared.example.invalid"
    operator_host       = "shared.example.invalid"
    server_image_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [module.server.helm_release.grdr_server]
}

run "reject_empty_server_secret" {
  command = plan

  variables {
    project_id             = "grdr-example-project"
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
    project_id          = "grdr-example-project"
    ingress_host        = "Shared.Example.Invalid."
    operator_host       = "shared.example.invalid"
    server_image_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [module.server.helm_release.grdr_server]
}

run "reject_imds_ipv6_operator_cidr" {
  command = plan

  variables {
    project_id           = "grdr-example-project"
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["fd00:ec2::254/128"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_leading_zero_imds_ipv6_operator_cidr" {
  command = plan

  variables {
    project_id           = "grdr-example-project"
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["fd00:0ec2::254/128"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_expanded_ipv6_wildcard_operator_cidr" {
  command = plan

  variables {
    project_id           = "grdr-example-project"
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["0000::/0"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_169_supernet_operator_cidr" {
  command = plan

  variables {
    project_id           = "grdr-example-project"
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["169.240.0.0/12"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_fd00_supernet_operator_cidr" {
  command = plan

  variables {
    project_id           = "grdr-example-project"
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["fd00:ec0::/30"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_fe00_supernet_operator_cidr" {
  command = plan

  variables {
    project_id           = "grdr-example-project"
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
    project_id           = "grdr-example-project"
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["0:0:0:0:0:fffe:0:0/95"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_loopback_ipv6_operator_cidr" {
  command = plan

  variables {
    project_id           = "grdr-example-project"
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
    project_id           = "grdr-example-project"
    ingress_host         = "grdr.example.invalid"
    operator_host        = "ops.grdr.example.invalid"
    operator_allow_cidrs = ["::0:1/128"]
    server_image_digest  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}
