// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

variable "name_prefix" {
  type        = string
  description = "Prefix for every Kubernetes object and the Helm release this module creates."
}

variable "namespace" {
  type        = string
  description = "Namespace the module creates for the server, its Secrets and the Helm release."
}

variable "service_account_name" {
  type        = string
  description = "ServiceAccount the cloud workload identity is bound to."
}

variable "service_account_annotations" {
  type        = map(string)
  description = "Annotations that tie the ServiceAccount to its cloud identity (empty when the cloud binds by name)."
  default     = {}
}

variable "server_image_digest" {
  type        = string
  description = "Immutable sha256 digest of the grdr-server image from the release manifest."

  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.server_image_digest)) && !startswith(var.server_image_digest, "sha256:0000000000000000")
    error_message = "server_image_digest must be a non-zero immutable sha256:<64-hex> digest."
  }
}

variable "chart_repository" {
  type        = string
  description = "OCI registry that publishes the grdr-server chart (registries.helm_oci in deploy/release/dist.toml)."
  default     = "oci://ghcr.io/416rehman/charts"
}

variable "chart_version" {
  type        = string
  description = "Published chart version. Null installs the newest published chart; pin it for repeatable applies (OCI publishing tracked in #1361)."
  default     = null
}

variable "helm_chart_path" {
  type        = string
  description = "Optional local chart directory overriding chart_repository and chart_version."
  default     = null

  validation {
    condition     = var.helm_chart_path == null || length(trimspace(var.helm_chart_path)) > 0
    error_message = "helm_chart_path must be null or a non-empty path."
  }
}

variable "ingress_host" {
  type        = string
  description = "Hostname of the Console and API."
}

variable "operator_host" {
  type        = string
  description = "Distinct hostname of the Operator plane (D-70)."

  validation {
    condition     = length(trimspace(var.operator_host)) > 0
    error_message = "operator_host must be non-empty and configured separately from ingress_host (D-70)."
  }
}

variable "operator_allow_cidrs" {
  type        = list(string)
  description = "Source CIDRs allowed to reach the Operator plane."
}

variable "api_ingress_namespaces" {
  type        = list(string)
  description = "Namespaces of the ingress controllers allowed to reach the Console and API."
}

variable "operator_ingress_namespaces" {
  type        = list(string)
  description = "Namespaces of the ingress controllers allowed to reach the Operator plane."
}

variable "egress_allow_cidrs" {
  type        = list(string)
  description = "Networks the server may connect to: PostgreSQL, the object store and the message bus. Override with your VPC or service CIDRs in production."
  default     = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

  validation {
    condition = (
      length(var.egress_allow_cidrs) > 0 &&
      alltrue([
        for c in var.egress_allow_cidrs : (
          can(cidrsubnet(c, 0, 0)) &&
          !can(regex("^(?:(?:[0-9]{1,3}\\.){3}[0-9]{1,3}/[01]$|0\\.|127\\.|(?:[0-9]|[1-9][0-9]|1[0-8][0-9]|19[01])\\.[^/]+/[0-7]$|169\\.(?:254\\.|[^/]+/[0-8]$|(?:1[2-9][0-9]|2[0-4][0-9]|25[0-5])\\.[^/]+/(?:9|1[0-5])$)|[0-9A-Fa-f:]+/[0-7]$|(?:0+:)+:(?:0+:)*0*/|::(?:0+:)*0*/|(?:0+:){1,7}0+/|(?:::(?:0+:)*|(?:0+:){1,7}:?(?:0+:)*)0*1/|(?:(?:0+:)+:(?:0+:)*|::(?:0+:)*|(?:0+:){5})(?:[^/]*/(?:[0-7]?[0-9]|80)$|[89a-fA-F][0-9a-fA-F]{3}:[^/]+/81$|[c-fC-F][0-9a-fA-F]{3}:[^/]+/82$|[eEfF][0-9a-fA-F]{3}:[^/]+/83$|[fF][0-9a-fA-F]{3}:[^/]+/84$|[fF][89a-fA-F][0-9a-fA-F]{2}:[^/]+/85$|[fF][c-fC-F][0-9a-fA-F]{2}:[^/]+/86$|[fF][eEfF][0-9a-fA-F]{2}:[^/]+/87$|[fF]{2}[0-9a-fA-F]{2}:[^/]+/88$|[fF]{2}[89a-fA-F][0-9a-fA-F]:[^/]+/89$|[fF]{2}[c-fC-F][0-9a-fA-F]:[^/]+/90$|[fF]{2}[eEfF][0-9a-fA-F]:[^/]+/91$|[fF]{3}[0-9a-fA-F]:[^/]+/92$|[fF]{3}[89a-fA-F]:[^/]+/93$|[fF]{3}[c-fC-F]:[^/]+/94$|[fF]{3}[eEfF]:[^/]+/95$|[fF]{4}:)|[fF][dD][0-9a-fA-F]{2}:[^/]+/8$|[fF][dD][0-7][0-9a-fA-F]:[^/]+/(?:9|1[0-5])$|[fF][dD]00:[^/]+/16$|[fF][dD]00:(?:[0-7][0-9a-fA-F]{3}|[0-9a-fA-F]{1,3}|):[^/]*/17$|[fF][dD]00:(?:[0-3][0-9a-fA-F]{3}|[0-9a-fA-F]{1,3}|):[^/]*/18$|[fF][dD]00:(?:[01][0-9a-fA-F]{3}|[0-9a-fA-F]{1,3}|):[^/]*/19$|[fF][dD]00:(?:0[0-9a-fA-F]{3}|[0-9a-fA-F]{1,3}|):[^/]*/20$|[fF][dD]00:0*[89a-fA-F][0-9a-fA-F]{2}:[^/]+/21$|[fF][dD]00:0*[c-fC-F][0-9a-fA-F]{2}:[^/]+/22$|[fF][dD]00:0*[eEfF][0-9a-fA-F]{2}:[^/]+/23$|[fF][dD]00:0*[eE][0-9a-fA-F]{2}:[^/]+/24$|[fF][dD]00:0*[eE][89a-fA-F][0-9a-fA-F]:[^/]+/25$|[fF][dD]00:0*[eE][c-fC-F][0-9a-fA-F]:[^/]+/26$|[fF][dD]00:0*[eE][cCdD][0-9a-fA-F]:[^/]+/27$|[fF][dD]00:0*[eE][cC][0-9a-fA-F]:[^/]+/28$|[fF][dD]00:0*[eE][cC][0-7]:[^/]+/29$|[fF][dD]00:0*[eE][cC][0-3]:[^/]+/30$|[fF][dD]00:0*[eE][cC][23]:[^/]+/31$|[fF][dD]00:0*[eE][cC]2[:/]|[fF][eE][0-9a-fA-F]{2}:[^/]+/8$|[fF][eE][89aAbB][0-9a-fA-F]:)", c))
        )
      ])
    )
    error_message = "egress_allow_cidrs must be non-empty valid CIDRs and must never allow wildcard, loopback, or IMDS/link-local ranges."
  }
}

variable "database" {
  type = object({
    host           = string
    port           = optional(number, 5432)
    name           = string
    owner_username = string
  })
  description = "Host, port, database name and migration owner username for the cloud PostgreSQL instance."
}

variable "database_owner_password" {
  type        = string
  description = "Optional migration owner password used only when database_existing_secret is null. Leave null to keep cloud-managed passwords out of Terraform state and populate the database Secret via External Secrets Operator or the Secrets Store CSI driver."
  default     = null
  sensitive   = true

  validation {
    condition     = var.database_owner_password == null || length(var.database_owner_password) > 0
    error_message = "database_owner_password must be null or non-empty."
  }
}

variable "database_runtime_username" {
  type        = string
  description = "Least-privilege serving role created by the module when database_owner_password is set."
  default     = "grdr_runtime"

  validation {
    condition     = can(regex("^[a-z_][a-z0-9_]{0,62}$", var.database_runtime_username))
    error_message = "database_runtime_username must be a valid lowercase PostgreSQL identifier."
  }
}

variable "database_operator_username" {
  type        = string
  description = "Isolated operator-realm role (D-70) granted only operator_kv by migrations; must be grdr_operator."
  default     = "grdr_operator"

  validation {
    condition     = var.database_operator_username == "grdr_operator"
    error_message = "database_operator_username must be grdr_operator to match crates/grdr-rel-postgres/src/migrations.rs."
  }
}

variable "database_ca_cert_pem" {
  type        = string
  description = "Optional PEM CA bundle used by the database-roles Job to verify PostgreSQL TLS under verify-full."
  default     = null
}

variable "database_roles_image" {
  type        = string
  description = "PostgreSQL client image that creates the runtime and operator roles. Keep the digest in step with deploy/compose/ha.yml."
  default     = "docker.io/library/postgres:18-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71"
}

variable "database_roles_timeout" {
  type        = string
  description = "How long apply waits for the database roles Job to complete."
  default     = "10m"
}

variable "object_store" {
  type = object({
    endpoint      = string
    bucket        = string
    backup_bucket = string
    region        = optional(string, "")
  })
  description = "The lake and backup buckets wired into the Helm release."
}

variable "server_existing_secret" {
  type        = string
  description = "Optional Secret holding api-token, enroll-token, operator-token and key (32 raw bytes). Null creates one with generated values. Never reuse this Secret for grdr-node-sensor server.enrollExistingSecret; give sensors a separate enroll-token-only Secret."
  default     = null

  validation {
    condition     = var.server_existing_secret == null || length(trimspace(var.server_existing_secret)) > 0
    error_message = "server_existing_secret must be null or non-empty."
  }
}

variable "database_existing_secret" {
  type        = string
  description = "Optional Secret holding database-url, migration-url and operator-url. Null uses <name_prefix>-database (populated by the module when database_owner_password is set, or externally via CSI/ESO)."
  default     = null

  validation {
    condition     = var.database_existing_secret == null || length(trimspace(var.database_existing_secret)) > 0
    error_message = "database_existing_secret must be null or non-empty."
  }
}

variable "object_store_existing_secret" {
  type        = string
  description = "Optional Secret with static object store credentials for clusters without workload identity."
  default     = ""
}

variable "operator_client_ca_existing_secret" {
  type        = string
  description = "Optional Secret with the CA (ca.crt) that signs Operator client certificates."
  default     = ""
}

variable "ingress_tls_secret_name" {
  type        = string
  description = "Optional TLS Secret for the Console host. Null issues one from a private CA."
  default     = null

  validation {
    condition     = var.ingress_tls_secret_name == null || length(trimspace(var.ingress_tls_secret_name)) > 0
    error_message = "ingress_tls_secret_name must be null or non-empty."
  }
}

variable "operator_tls_secret_name" {
  type        = string
  description = "Optional TLS Secret for the Operator host. Null issues one from a private CA."
  default     = null

  validation {
    condition     = var.operator_tls_secret_name == null || length(trimspace(var.operator_tls_secret_name)) > 0
    error_message = "operator_tls_secret_name must be null or non-empty."
  }
}

variable "ingress_proxy_tls_secret_name" {
  type        = string
  description = "Secret with ca.crt for the Console backend. Required when ingress_tls_secret_name is supplied."
  default     = null

  validation {
    condition     = var.ingress_tls_secret_name == null || (var.ingress_proxy_tls_secret_name != null && length(trimspace(var.ingress_proxy_tls_secret_name)) > 0)
    error_message = "Supply ingress_proxy_tls_secret_name with ingress_tls_secret_name: the module cannot vouch for a certificate it did not issue."
  }
}

variable "operator_proxy_tls_secret_name" {
  type        = string
  description = "Secret with ca.crt for the Operator backend. Required when operator_tls_secret_name is supplied."
  default     = null

  validation {
    condition     = var.operator_tls_secret_name == null || (var.operator_proxy_tls_secret_name != null && length(trimspace(var.operator_proxy_tls_secret_name)) > 0)
    error_message = "Supply operator_proxy_tls_secret_name with operator_tls_secret_name: the module cannot vouch for a certificate it did not issue."
  }
}

variable "tls_validity_hours" {
  type        = number
  description = "Lifetime of the leaf certificates the module issues. The private CA lives twice as long, and certificates renew inside their last quarter."
  default     = 8760

  validation {
    condition     = var.tls_validity_hours >= 24
    error_message = "tls_validity_hours must be at least 24."
  }
}
