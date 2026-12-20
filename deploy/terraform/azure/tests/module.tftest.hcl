mock_provider "azurerm" {}
mock_provider "helm" {}
mock_provider "kubernetes" {}
mock_provider "random" {}
mock_provider "tls" {}

run "valid_ha_defaults" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  assert {
    condition     = var.postgresql_version == "18"
    error_message = "Default Azure PostgreSQL version must remain 18."
  }

  assert {
    condition     = azurerm_key_vault_key.cmk.key_size == 4096
    error_message = "Azure Key Vault CMK must use 4096-bit RSA."
  }

  assert {
    condition     = azurerm_storage_container_immutability_policy.backup[0].locked == true
    error_message = "Azure backup container immutability policy must be locked."
  }

  assert {
    condition     = azurerm_storage_account.this.public_network_access_enabled == false
    error_message = "Azure Storage Account must disable public network access."
  }

  assert {
    condition     = azurerm_postgresql_flexible_server.this.public_network_access_enabled == false && azurerm_postgresql_flexible_server.this.geo_redundant_backup_enabled == false
    error_message = "Azure PostgreSQL Flexible Server must disable public access and defer geo-backup until a secondary CMK is supplied."
  }

  assert {
    condition     = azurerm_role_assignment.backup_blob_contributor[0].role_definition_name == "Storage Blob Data Contributor"
    error_message = "Azure server identity must hold Storage Blob Data Contributor on locked backup container."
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

run "geo_backup_with_secondary_cmk" {
  command = plan

  variables {
    aks_oidc_issuer_url                  = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id     = "00000000-0000-0000-0000-000000000001"
    ingress_host                         = "grdr.example.invalid"
    operator_host                        = "ops.grdr.example.invalid"
    geo_redundant_backup_enabled         = true
    geo_backup_key_vault_key_id          = "https://grdr-dr-kv.vault.azure.net/keys/grdr-dr-cmk/00000000000000000000000000000002"
    geo_backup_user_assigned_identity_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/grdr-dr/providers/Microsoft.ManagedIdentity/userAssignedIdentities/grdr-dr-cmk"
    server_image_digest                  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  assert {
    condition     = azurerm_postgresql_flexible_server.this.customer_managed_key[0].geo_backup_key_vault_key_id == var.geo_backup_key_vault_key_id && azurerm_postgresql_flexible_server.this.customer_managed_key[0].geo_backup_user_assigned_identity_id == var.geo_backup_user_assigned_identity_id
    error_message = "Geo-redundant CMK key and identity must be wired into azurerm_postgresql_flexible_server."
  }
}

run "reject_geo_backup_without_secondary_cmk" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    geo_redundant_backup_enabled     = true
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [azurerm_postgresql_flexible_server.this]
}

run "external_backup_container_override" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    backup_container_name            = "partner-backups"
    backup_storage_account_endpoint  = "https://partnerbackups.blob.core.windows.net/"
    backup_container_resource_id     = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/partner-rg/providers/Microsoft.Storage/storageAccounts/partnerbackups/blobServices/default/containers/partner-backups"
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  assert {
    condition     = length(azurerm_storage_container.backup) == 0 && local.backup_container_name == "partner-backups" && length(azurerm_role_assignment.backup_blob_contributor) == 1
    error_message = "External backup container must skip local creation and grant Contributor on the supplied resource ID."
  }
}

run "reject_wildcard_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["0.0.0.0/0"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_same_operator_host_d70" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "shared.example.invalid"
    operator_host                    = "shared.example.invalid"
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [module.server.helm_release.grdr_server]
}

run "reject_empty_server_secret" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    server_existing_secret           = ""
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.server_existing_secret]
}

run "reject_case_normalized_operator_host_d70" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "Shared.Example.Invalid."
    operator_host                    = "shared.example.invalid"
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [module.server.helm_release.grdr_server]
}

run "reject_loopback_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["127.0.0.1/32"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_expanded_ipv6_wildcard_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["::000/0"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_v4_mapped_hex_imds_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["::ffff:a9fe:a9fe/128"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_169_supernet_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["169.224.0.0/11"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_fd00_supernet_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["fd00::/8"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_fe00_supernet_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["fe00::/8"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_v4_mapped_supernet_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["::fffe:0:0/95"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_loopback_ipv6_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["::1/128"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}

run "reject_loopback_ipv6_expanded_operator_cidr" {
  command = plan

  variables {
    aks_oidc_issuer_url              = "https://oidc.example.invalid/tenant/issuer"
    postgres_administrator_object_id = "00000000-0000-0000-0000-000000000001"
    ingress_host                     = "grdr.example.invalid"
    operator_host                    = "ops.grdr.example.invalid"
    operator_allow_cidrs             = ["::0:1/128"]
    server_image_digest              = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  }

  expect_failures = [var.operator_allow_cidrs]
}
