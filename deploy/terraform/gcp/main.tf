// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

check "distinct_operator_host" {
  assert {
    condition     = local.normalized_operator_host != local.normalized_ingress_host
    error_message = "D-70 requires operator_host to differ from ingress_host."
  }
}

locals {
  create_network            = var.network_self_link == null
  network_self_link         = local.create_network ? google_compute_network.this[0].self_link : var.network_self_link
  create_backup_bucket      = var.backup_bucket_name == null
  backup_project_id         = coalesce(var.backup_project_id, var.project_id)
  backup_kms_key_id         = coalesce(var.backup_kms_key_id, google_kms_crypto_key.this.id)
  data_bucket_name          = "${var.project_id}-${var.name_prefix}-lake-data"
  backup_bucket_target_name = local.create_backup_bucket ? "${local.backup_project_id}-${var.name_prefix}-backups" : var.backup_bucket_name
  backup_bucket_name        = local.create_backup_bucket ? google_storage_bucket.backup[0].name : var.backup_bucket_name
  wif_member                = "serviceAccount:${var.project_id}.svc.id.goog[${var.kubernetes_namespace}/${var.service_account_name}]"
  normalized_ingress_host   = trimsuffix(lower(trimspace(var.ingress_host)), ".")
  normalized_operator_host  = trimsuffix(lower(trimspace(var.operator_host)), ".")
}

data "google_project" "current" {
  project_id = var.project_id
}

data "google_storage_project_service_account" "gcs" {
  project = var.project_id
}

data "google_storage_project_service_account" "backup_gcs" {
  count   = local.create_backup_bucket && var.backup_project_id != null && var.backup_project_id != var.project_id ? 1 : 0
  project = var.backup_project_id
}

resource "google_project_service_identity" "cloudsql" {
  project = var.project_id
  service = "sqladmin.googleapis.com"
}

resource "google_compute_network" "this" {
  count                   = local.create_network ? 1 : 0
  name                    = "${var.name_prefix}-vpc"
  project                 = var.project_id
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "private" {
  count                    = local.create_network ? 1 : 0
  name                     = "${var.name_prefix}-private"
  project                  = var.project_id
  region                   = var.region
  network                  = google_compute_network.this[0].id
  ip_cidr_range            = "10.44.0.0/20"
  private_ip_google_access = true
}

resource "google_compute_global_address" "private_service_access" {
  count         = var.create_private_service_connection ? 1 : 0
  name          = "${var.name_prefix}-psa-range"
  project       = var.project_id
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = var.private_service_access_prefix_length
  network       = local.network_self_link
}

resource "google_service_networking_connection" "private_vpc_connection" {
  count                   = var.create_private_service_connection ? 1 : 0
  network                 = local.network_self_link
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_service_access[0].name]
}

resource "google_kms_key_ring" "this" {
  name     = "${var.name_prefix}-keyring"
  project  = var.project_id
  location = var.region
}

resource "google_kms_crypto_key" "this" {
  name            = "${var.name_prefix}-key"
  key_ring        = google_kms_key_ring.this.id
  rotation_period = "31536000s"

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key_iam_member" "gcs_cmek" {
  crypto_key_id = google_kms_crypto_key.this.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${data.google_storage_project_service_account.gcs.email_address}"
}

resource "google_kms_crypto_key_iam_member" "backup_gcs_cmek" {
  count = local.create_backup_bucket && (
    (var.backup_kms_key_id != null && var.backup_kms_key_id != google_kms_crypto_key.this.id) ||
    (var.backup_project_id != null && var.backup_project_id != var.project_id)
  ) ? 1 : 0
  crypto_key_id = local.backup_kms_key_id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = var.backup_project_id != null && var.backup_project_id != var.project_id ? "serviceAccount:${data.google_storage_project_service_account.backup_gcs[0].email_address}" : "serviceAccount:${data.google_storage_project_service_account.gcs.email_address}"
}

resource "google_kms_crypto_key_iam_member" "cloudsql_cmek" {
  crypto_key_id = google_kms_crypto_key.this.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = google_project_service_identity.cloudsql.member
}

resource "google_sql_database_instance" "this" {
  name                = "${var.name_prefix}-postgres"
  project             = var.project_id
  region              = var.region
  database_version    = var.postgresql_version
  deletion_protection = var.enable_deletion_protection

  encryption_key_name = google_kms_crypto_key.this.id

  settings {
    tier              = var.db_tier
    availability_type = "REGIONAL"

    ip_configuration {
      ipv4_enabled    = false
      private_network = local.network_self_link
      ssl_mode        = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      transaction_log_retention_days = 7
      backup_retention_settings {
        retained_backups = var.backup_retention_days
      }
    }
  }

  depends_on = [
    google_kms_crypto_key_iam_member.cloudsql_cmek,
    google_service_networking_connection.private_vpc_connection,
  ]
}

resource "google_sql_database" "grdr" {
  name     = "grdr"
  project  = var.project_id
  instance = google_sql_database_instance.this.name
}

resource "google_storage_bucket" "data" {
  name                        = local.data_bucket_name
  project                     = var.project_id
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  encryption {
    default_kms_key_name = google_kms_crypto_key.this.id
  }

  lifecycle_rule {
    condition {
      days_since_noncurrent_time = var.backup_retention_days
      with_state                 = "ARCHIVED"
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.gcs_cmek]
}

# GCS forbids combining object versioning with a locked Bucket Lock retention policy.
resource "google_storage_bucket" "backup" {
  count                       = local.create_backup_bucket ? 1 : 0
  name                        = local.backup_bucket_target_name
  project                     = local.backup_project_id
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  retention_policy {
    is_locked        = true
    retention_period = var.backup_retention_days * 86400
  }

  encryption {
    default_kms_key_name = local.backup_kms_key_id
  }

  depends_on = [
    google_kms_crypto_key_iam_member.gcs_cmek,
    google_kms_crypto_key_iam_member.backup_gcs_cmek,
  ]
}

resource "google_service_account" "server" {
  account_id   = "${var.name_prefix}-server"
  project      = var.project_id
  display_name = "Guardrails ADR server workload identity"
}

resource "google_storage_bucket_iam_member" "data_admin" {
  bucket = google_storage_bucket.data.name
  role   = "roles/storage.objectUser"
  member = "serviceAccount:${google_service_account.server.email}"
}

resource "google_storage_bucket_iam_member" "backup_admin" {
  bucket = local.backup_bucket_name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.server.email}"
}

resource "google_storage_bucket_iam_member" "backup_viewer" {
  bucket = local.backup_bucket_name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.server.email}"
}

resource "google_kms_crypto_key_iam_member" "server_kms" {
  crypto_key_id = google_kms_crypto_key.this.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${google_service_account.server.email}"
}

resource "google_kms_crypto_key_iam_member" "server_backup_kms" {
  count         = var.backup_kms_key_id != null && var.backup_kms_key_id != google_kms_crypto_key.this.id ? 1 : 0
  crypto_key_id = var.backup_kms_key_id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${google_service_account.server.email}"
}

resource "google_service_account_iam_member" "gke_wif" {
  service_account_id = google_service_account.server.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.wif_member
}

module "server" {
  source = "../modules/server"

  name_prefix          = var.name_prefix
  namespace            = var.kubernetes_namespace
  service_account_name = var.service_account_name
  service_account_annotations = {
    "iam.gke.io/gcp-service-account" = google_service_account.server.email
  }
  server_image_digest                = var.server_image_digest
  chart_repository                   = var.chart_repository
  chart_version                      = var.chart_version
  helm_chart_path                    = var.helm_chart_path
  ingress_host                       = var.ingress_host
  operator_host                      = var.operator_host
  operator_allow_cidrs               = var.operator_allow_cidrs
  api_ingress_namespaces             = var.api_ingress_namespaces
  operator_ingress_namespaces        = var.operator_ingress_namespaces
  egress_allow_cidrs                 = var.egress_allow_cidrs
  server_existing_secret             = var.server_existing_secret
  database_existing_secret           = var.database_existing_secret
  database_owner_password            = var.database_owner_password
  database_runtime_username          = var.database_runtime_username
  database_operator_username         = var.database_operator_username
  database_ca_cert_pem               = var.database_ca_cert_pem
  database_roles_image               = var.database_roles_image
  object_store_existing_secret       = var.object_store_existing_secret
  operator_client_ca_existing_secret = var.operator_client_ca_existing_secret
  ingress_tls_secret_name            = var.ingress_tls_secret_name
  operator_tls_secret_name           = var.operator_tls_secret_name
  ingress_proxy_tls_secret_name      = var.ingress_proxy_tls_secret_name
  operator_proxy_tls_secret_name     = var.operator_proxy_tls_secret_name
  tls_validity_hours                 = var.tls_validity_hours

  database = {
    host           = google_sql_database_instance.this.private_ip_address
    port           = 5432
    name           = google_sql_database.grdr.name
    owner_username = var.database_owner_username
  }

  object_store = {
    endpoint      = "https://storage.googleapis.com"
    bucket        = google_storage_bucket.data.name
    backup_bucket = local.backup_bucket_name
    region        = var.region
  }

  depends_on = [
    google_sql_database_instance.this,
    google_service_account_iam_member.gke_wif,
  ]
}
