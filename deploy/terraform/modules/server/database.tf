// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

locals {
  database_url_key           = "database-url"
  database_migration_url_key = "migration-url"
  database_operator_url_key  = "operator-url"
  database_authority         = "${strcontains(var.database.host, ":") ? "[${var.database.host}]" : var.database.host}:${var.database.port}/${var.database.name}"
  database_dsn_query         = "?sslmode=verify-full"

  database_roles_distinct = (
    var.database_runtime_username != var.database.owner_username &&
    var.database_operator_username != var.database.owner_username &&
    var.database_runtime_username != var.database_operator_username
  )

  database_urls = local.create_database_secret ? {
    (local.database_url_key)           = "postgres://${urlencode(var.database_runtime_username)}:${urlencode(random_password.runtime[0].result)}@${local.database_authority}${local.database_dsn_query}"
    (local.database_migration_url_key) = "postgres://${urlencode(var.database.owner_username)}:${urlencode(var.database_owner_password)}@${local.database_authority}${local.database_dsn_query}"
    (local.database_operator_url_key)  = "postgres://${urlencode(var.database_operator_username)}:${urlencode(random_password.operator[0].result)}@${local.database_authority}${local.database_dsn_query}"
  } : {}

  database_roles_script = <<-SQL
    \getenv runtime_password RUNTIME_PASSWORD
    \getenv operator_password OPERATOR_PASSWORD
    SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', :'runtime_user')
      WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'runtime_user') \gexec
    SELECT format('ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'runtime_user', :'runtime_password') \gexec
    SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'runtime_user') \gexec
    SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'runtime_user') \gexec
    SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', current_user, :'runtime_user') \gexec
    SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO %I', current_user, :'runtime_user') \gexec
    SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', :'operator_user')
      WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'operator_user') \gexec
    SELECT format('ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'operator_user', :'operator_password') \gexec
    SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'operator_user') \gexec
    SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'operator_user') \gexec
  SQL
  database_secret_mode = (
    var.database_existing_secret != null ? "existing_secret" :
    var.database_owner_password != null ? "module_managed" :
    "external_csi_or_eso_required"
  )
}

resource "random_password" "runtime" {
  count   = local.create_database_secret ? 1 : 0
  length  = 48
  special = false
}

resource "random_password" "operator" {
  count   = local.create_database_secret ? 1 : 0
  length  = 48
  special = false
}

resource "kubernetes_secret_v1" "database" {
  count = local.create_database_secret ? 1 : 0

  metadata {
    name      = local.database_secret_name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }

  data = local.database_urls

  lifecycle {
    precondition {
      condition     = local.database_roles_distinct
      error_message = "Owner, runtime and operator PostgreSQL role names must all be distinct."
    }
  }
}

resource "kubernetes_secret_v1" "database_roles" {
  count = local.create_database_secret ? 1 : 0

  metadata {
    name      = "${var.name_prefix}-database-roles"
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }

  data = {
    "owner-password"    = var.database_owner_password
    "runtime-password"  = random_password.runtime[0].result
    "operator-password" = random_password.operator[0].result
  }
}

resource "kubernetes_config_map_v1" "database_ca" {
  count = local.create_database_secret && var.database_ca_cert_pem != null ? 1 : 0

  metadata {
    name      = "${var.name_prefix}-database-ca"
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }

  data = {
    "ca.crt" = var.database_ca_cert_pem
  }
}

resource "kubernetes_config_map_v1" "database_roles" {
  count = local.create_database_secret ? 1 : 0

  metadata {
    name      = "${var.name_prefix}-database-roles"
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }

  data = {
    "roles.sql" = local.database_roles_script
  }
}

resource "kubernetes_job_v1" "database_roles" {
  count = local.create_database_secret ? 1 : 0

  metadata {
    name      = "${var.name_prefix}-database-roles"
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }

  spec {
    backoff_limit              = 6
    ttl_seconds_after_finished = 300

    template {
      metadata {
        labels = { "app.kubernetes.io/name" = "${var.name_prefix}-database-roles" }
      }

      spec {
        automount_service_account_token = false
        restart_policy                  = "OnFailure"

        security_context {
          run_as_non_root = true
          run_as_user     = 70
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name  = "psql"
          image = var.database_roles_image
          args = [
            "psql", "-X", "-v", "ON_ERROR_STOP=1",
            "-v", "runtime_user=${var.database_runtime_username}",
            "-v", "operator_user=${var.database_operator_username}",
            "-f", "/scripts/roles.sql",
          ]

          env {
            name  = "PGHOST"
            value = var.database.host
          }
          env {
            name  = "PGPORT"
            value = tostring(var.database.port)
          }
          env {
            name  = "PGDATABASE"
            value = var.database.name
          }
          env {
            name  = "PGUSER"
            value = var.database.owner_username
          }
          env {
            name  = "PGSSLMODE"
            value = "verify-full"
          }
          dynamic "env" {
            for_each = var.database_ca_cert_pem != null ? [1] : []
            content {
              name  = "PGSSLROOTCERT"
              value = "/etc/ssl/certs/db-ca/ca.crt"
            }
          }
          env {
            name = "PGPASSWORD"
            value_from {
              secret_key_ref {
                name = kubernetes_secret_v1.database_roles[0].metadata[0].name
                key  = "owner-password"
              }
            }
          }
          env {
            name = "RUNTIME_PASSWORD"
            value_from {
              secret_key_ref {
                name = kubernetes_secret_v1.database_roles[0].metadata[0].name
                key  = "runtime-password"
              }
            }
          }
          env {
            name = "OPERATOR_PASSWORD"
            value_from {
              secret_key_ref {
                name = kubernetes_secret_v1.database_roles[0].metadata[0].name
                key  = "operator-password"
              }
            }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }

          volume_mount {
            name       = "scripts"
            mount_path = "/scripts"
            read_only  = true
          }

          dynamic "volume_mount" {
            for_each = var.database_ca_cert_pem != null ? [1] : []
            content {
              name       = "db-ca"
              mount_path = "/etc/ssl/certs/db-ca"
              read_only  = true
            }
          }
        }

        volume {
          name = "scripts"
          config_map {
            name = kubernetes_config_map_v1.database_roles[0].metadata[0].name
          }
        }

        dynamic "volume" {
          for_each = var.database_ca_cert_pem != null ? [1] : []
          content {
            name = "db-ca"
            config_map {
              name = kubernetes_config_map_v1.database_ca[0].metadata[0].name
            }
          }
        }
      }
    }
  }

  wait_for_completion = true

  timeouts {
    create = var.database_roles_timeout
    update = var.database_roles_timeout
  }

  depends_on = [
    kubernetes_secret_v1.database,
    kubernetes_secret_v1.database_roles,
  ]

  lifecycle {
    replace_triggered_by = [
      random_password.runtime,
      random_password.operator,
    ]
    precondition {
      condition     = local.database_roles_distinct
      error_message = "Owner, runtime and operator PostgreSQL role names must all be distinct."
    }
  }
}
