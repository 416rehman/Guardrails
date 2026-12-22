mock_provider "helm" {}
mock_provider "kubernetes" {}
mock_provider "random" {}
mock_provider "tls" {}

run "valid_server_defaults" {
  command = plan

  variables {
    name_prefix                 = "grdr"
    namespace                   = "grdr-system"
    service_account_name        = "grdr-server"
    server_image_digest         = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    ingress_host                = "grdr.example.invalid"
    operator_host               = "ops.grdr.example.invalid"
    operator_allow_cidrs        = ["10.0.0.0/8"]
    api_ingress_namespaces      = ["ingress-nginx"]
    operator_ingress_namespaces = ["ingress-nginx"]
    database = {
      host           = "fd00::10"
      port           = 5432
      name           = "grdr"
      owner_username = "grdr"
    }
    database_owner_password = "example-only-password-never-used"
    object_store = {
      endpoint      = "https://objects.example.invalid"
      bucket        = "grdr-data"
      backup_bucket = "grdr-backups"
      region        = "us-east-1"
    }
  }

  assert {
    condition     = strcontains(local.database_authority, "[fd00::10]:5432/grdr")
    error_message = "IPv6 database hosts must be bracketed in PostgreSQL DSNs."
  }

  assert {
    condition     = kubernetes_job_v1.database_roles[0].spec[0].ttl_seconds_after_finished == 300 && kubernetes_job_v1.database_roles[0].spec[0].template[0].spec[0].automount_service_account_token == false
    error_message = "database-roles Job must set TTL cleanup and disable ServiceAccount token automounting."
  }
}

run "reject_same_operator_host_precondition" {
  command = plan

  variables {
    name_prefix                 = "grdr"
    namespace                   = "grdr-system"
    service_account_name        = "grdr-server"
    server_image_digest         = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    ingress_host                = "Shared.Example.Invalid."
    operator_host               = "shared.example.invalid"
    operator_allow_cidrs        = ["10.0.0.0/8"]
    api_ingress_namespaces      = ["ingress-nginx"]
    operator_ingress_namespaces = ["ingress-nginx"]
    database = {
      host           = "db.example.invalid"
      port           = 5432
      name           = "grdr"
      owner_username = "grdr"
    }
    object_store = {
      endpoint      = "https://objects.example.invalid"
      bucket        = "grdr-data"
      backup_bucket = "grdr-backups"
      region        = "us-east-1"
    }
  }

  expect_failures = [helm_release.grdr_server]
}

run "reject_operator_client_ca_without_proxy_tls" {
  command = plan

  variables {
    name_prefix                        = "grdr"
    namespace                          = "grdr-system"
    service_account_name               = "grdr-server"
    server_image_digest                = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    ingress_host                       = "grdr.example.invalid"
    operator_host                      = "ops.grdr.example.invalid"
    operator_allow_cidrs               = ["10.0.0.0/8"]
    api_ingress_namespaces             = ["ingress-nginx"]
    operator_ingress_namespaces        = ["ingress-nginx"]
    operator_client_ca_existing_secret = "ops-client-ca"
    database = {
      host           = "db.example.invalid"
      port           = 5432
      name           = "grdr"
      owner_username = "grdr"
    }
    object_store = {
      endpoint      = "https://objects.example.invalid"
      bucket        = "grdr-data"
      backup_bucket = "grdr-backups"
      region        = "us-east-1"
    }
  }

  expect_failures = [helm_release.grdr_server]
}

run "reject_non_canonical_operator_db_role" {
  command = plan

  variables {
    name_prefix                 = "grdr"
    namespace                   = "grdr-system"
    service_account_name        = "grdr-server"
    server_image_digest         = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    ingress_host                = "grdr.example.invalid"
    operator_host               = "ops.grdr.example.invalid"
    operator_allow_cidrs        = ["10.0.0.0/8"]
    api_ingress_namespaces      = ["ingress-nginx"]
    operator_ingress_namespaces = ["ingress-nginx"]
    database_operator_username  = "custom_operator"
    database = {
      host           = "db.example.invalid"
      port           = 5432
      name           = "grdr"
      owner_username = "grdr"
    }
    object_store = {
      endpoint      = "https://objects.example.invalid"
      bucket        = "grdr-data"
      backup_bucket = "grdr-backups"
      region        = "us-east-1"
    }
  }

  expect_failures = [var.database_operator_username]
}
