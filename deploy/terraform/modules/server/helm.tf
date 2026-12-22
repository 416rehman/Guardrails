// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

resource "helm_release" "grdr_server" {
  name             = "${var.name_prefix}-server"
  namespace        = kubernetes_namespace_v1.this.metadata[0].name
  create_namespace = false
  repository       = var.helm_chart_path == null ? var.chart_repository : null
  chart            = var.helm_chart_path == null ? "grdr-server" : var.helm_chart_path
  version          = var.helm_chart_path == null ? var.chart_version : null

  values = [
    yamlencode({
      profile        = "ha"
      existingSecret = local.server_secret_name
      image          = { digest = var.server_image_digest }
      serviceAccount = {
        name        = var.service_account_name
        annotations = var.service_account_annotations
      }
      storage = {
        database = {
          existingSecret = local.database_secret_name
        }
        objectStore = {
          dir            = "/var/lib/grdr-objects"
          endpoint       = var.object_store.endpoint
          bucket         = var.object_store.bucket
          backupBucket   = var.object_store.backup_bucket
          region         = var.object_store.region
          existingSecret = var.object_store_existing_secret
        }
      }
      secrets = {
        outboxExistingSecret = local.server_secret_name
      }
      networkPolicy = {
        enabled                    = true
        allowIngressFromNamespaces = var.api_ingress_namespaces
        allowEgressCidrs           = var.egress_allow_cidrs
      }
      ingress = {
        enabled                = true
        host                   = var.ingress_host
        proxyTlsExistingSecret = local.console_proxy_secret
        tls = {
          enabled    = true
          secretName = local.console_tls_secret_name
        }
      }
      operator = {
        enabled = true
        clientCA = {
          existingSecret = var.operator_client_ca_existing_secret
        }
        ingress = {
          enabled                = true
          host                   = var.operator_host
          allowCidrs             = var.operator_allow_cidrs
          allowNamespaces        = var.operator_ingress_namespaces
          proxyTlsExistingSecret = local.operator_proxy_secret
          tls = {
            enabled    = true
            secretName = local.operator_tls_secret_name
          }
        }
      }
      metrics = {
        enabled = false
        port    = 9090
      }
    })
  ]

  lifecycle {
    precondition {
      condition     = local.normalized_operator_host != local.normalized_ingress_host
      error_message = "D-70 requires operator_host to differ from ingress_host."
    }

    precondition {
      condition     = var.operator_client_ca_existing_secret == "" || (var.operator_proxy_tls_secret_name != null && length(trimspace(var.operator_proxy_tls_secret_name)) > 0)
      error_message = "Supply operator_proxy_tls_secret_name whenever operator_client_ca_existing_secret is configured so ingress verifies the Operator backend CA explicitly."
    }
  }

  depends_on = [
    kubernetes_secret_v1.server,
    kubernetes_secret_v1.database,
    kubernetes_job_v1.database_roles,
    kubernetes_secret_v1.backend_ca,
    kubernetes_secret_v1.console_tls,
    kubernetes_secret_v1.operator_tls,
  ]
}
