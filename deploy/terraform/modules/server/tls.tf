// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

resource "tls_private_key" "ca" {
  count       = local.create_backend_ca ? 1 : 0
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_self_signed_cert" "ca" {
  count                 = local.create_backend_ca ? 1 : 0
  private_key_pem       = tls_private_key.ca[0].private_key_pem
  validity_period_hours = var.tls_validity_hours * 2
  early_renewal_hours   = floor(var.tls_validity_hours / 2)
  is_ca_certificate     = true

  subject {
    common_name = "${var.name_prefix}-backend-ca"
  }

  allowed_uses = [
    "cert_signing",
    "crl_signing",
    "digital_signature",
    "key_encipherment",
  ]
}

resource "kubernetes_secret_v1" "backend_ca" {
  count = local.create_backend_ca ? 1 : 0

  metadata {
    name      = local.backend_ca_name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }

  data = {
    "ca.crt" = tls_self_signed_cert.ca[0].cert_pem
  }
}

resource "tls_private_key" "console" {
  count       = local.create_console_tls ? 1 : 0
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_cert_request" "console" {
  count           = local.create_console_tls ? 1 : 0
  private_key_pem = tls_private_key.console[0].private_key_pem
  dns_names       = [local.normalized_ingress_host]

  subject {
    common_name = local.normalized_ingress_host
  }
}

resource "tls_locally_signed_cert" "console" {
  count                 = local.create_console_tls ? 1 : 0
  cert_request_pem      = tls_cert_request.console[0].cert_request_pem
  ca_private_key_pem    = tls_private_key.ca[0].private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca[0].cert_pem
  validity_period_hours = var.tls_validity_hours
  early_renewal_hours   = floor(var.tls_validity_hours / 4)

  allowed_uses = [
    "digital_signature",
    "key_encipherment",
    "server_auth",
  ]
}

resource "kubernetes_secret_v1" "console_tls" {
  count = local.create_console_tls ? 1 : 0
  type  = "kubernetes.io/tls"

  metadata {
    name      = local.console_tls_secret_name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }

  data = {
    "tls.crt" = tls_locally_signed_cert.console[0].cert_pem
    "tls.key" = tls_private_key.console[0].private_key_pem
  }
}

resource "tls_private_key" "operator" {
  count       = local.create_operator_tls ? 1 : 0
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_cert_request" "operator" {
  count           = local.create_operator_tls ? 1 : 0
  private_key_pem = tls_private_key.operator[0].private_key_pem
  dns_names       = [local.normalized_operator_host]

  subject {
    common_name = local.normalized_operator_host
  }
}

resource "tls_locally_signed_cert" "operator" {
  count                 = local.create_operator_tls ? 1 : 0
  cert_request_pem      = tls_cert_request.operator[0].cert_request_pem
  ca_private_key_pem    = tls_private_key.ca[0].private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca[0].cert_pem
  validity_period_hours = var.tls_validity_hours
  early_renewal_hours   = floor(var.tls_validity_hours / 4)

  allowed_uses = [
    "digital_signature",
    "key_encipherment",
    "server_auth",
  ]
}

resource "kubernetes_secret_v1" "operator_tls" {
  count = local.create_operator_tls ? 1 : 0
  type  = "kubernetes.io/tls"

  metadata {
    name      = local.operator_tls_secret_name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }

  data = {
    "tls.crt" = tls_locally_signed_cert.operator[0].cert_pem
    "tls.key" = tls_private_key.operator[0].private_key_pem
  }
}
