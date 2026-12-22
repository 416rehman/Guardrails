// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

locals {
  create_server_secret   = var.server_existing_secret == null
  create_database_secret = var.database_existing_secret == null && var.database_owner_password != null
  create_console_tls     = var.ingress_tls_secret_name == null
  create_operator_tls    = var.operator_tls_secret_name == null
  create_backend_ca      = local.create_console_tls || local.create_operator_tls

  server_secret_name   = local.create_server_secret ? "${var.name_prefix}-server" : var.server_existing_secret
  database_secret_name = var.database_existing_secret != null ? var.database_existing_secret : "${var.name_prefix}-database"
  backend_ca_name      = "${var.name_prefix}-backend-ca"

  console_tls_secret_name  = local.create_console_tls ? "${var.name_prefix}-console-tls" : var.ingress_tls_secret_name
  operator_tls_secret_name = local.create_operator_tls ? "${var.name_prefix}-operator-tls" : var.operator_tls_secret_name
  console_proxy_secret     = coalesce(var.ingress_proxy_tls_secret_name, local.backend_ca_name)
  operator_proxy_secret    = coalesce(var.operator_proxy_tls_secret_name, local.backend_ca_name)

  tokens = toset(["api", "enroll", "operator"])

  normalized_ingress_host  = trimsuffix(lower(trimspace(var.ingress_host)), ".")
  normalized_operator_host = trimsuffix(lower(trimspace(var.operator_host)), ".")
  console_url              = "https://${local.normalized_ingress_host}"
  operator_url             = "https://${local.normalized_operator_host}"

  enrolment_file_locations = {
    linux        = "/etc/grdr/install.toml"
    macos        = "/Library/Application Support/grdr/install.toml"
    env_override = "GRDR_INSTALL_FILE"
  }
}

resource "kubernetes_namespace_v1" "this" {
  metadata {
    name = var.namespace
    labels = {
      "pod-security.kubernetes.io/enforce" = "restricted"
      "pod-security.kubernetes.io/audit"   = "restricted"
      "pod-security.kubernetes.io/warn"    = "restricted"
    }
  }
}

resource "random_bytes" "token" {
  for_each = local.create_server_secret ? local.tokens : toset([])
  length   = 32
}

resource "random_bytes" "outbox" {
  count  = local.create_server_secret ? 1 : 0
  length = 32
}

resource "kubernetes_secret_v1" "server" {
  count = local.create_server_secret ? 1 : 0

  metadata {
    name      = local.server_secret_name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }

  data = {
    for name in local.tokens : "${name}-token" => random_bytes.token[name].hex
  }
  binary_data = {
    key = random_bytes.outbox[0].base64
  }
}
