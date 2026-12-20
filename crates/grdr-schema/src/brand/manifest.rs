// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The typed `grdr.brand.v1alpha1` manifest (design/36 section 2). Every table and key of
//! `brand.toml` has a field here; an unknown or missing key is a load error.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandManifest {
    pub schema: String,
    pub identity: BrandIdentity,
    pub hosts: BrandHosts,
    pub addresses: BrandAddresses,
    pub os_identity: BrandOsIdentity,
    pub display: BrandDisplay,
    pub windows_display: BrandWindowsDisplay,
    pub links: BrandLinks,
    pub assets: BrandAssets,
    pub tokens: BrandTokens,
    pub legal: BrandLegal,
}

/// `[identity]`: the Class A wire namespace and the product's names and domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandIdentity {
    pub namespace: String,
    pub product_name: String,
    pub short_name: String,
    pub publisher: String,
    pub domain: String,
    pub description: String,
    /// IANA private enterprise number for syslog structured data, when the brand holds one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iana_pen: Option<u32>,
}

/// A Class B value that inherits the brand domain when `on_domain` is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainBound {
    pub value: String,
    pub on_domain: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandHosts {
    pub product: DomainBound,
    pub updates: DomainBound,
    pub enrol: DomainBound,
    pub docs: DomainBound,
    pub status: DomainBound,
    pub console_default: DomainBound,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandAddresses {
    pub security: DomainBound,
    pub conduct: DomainBound,
    pub privacy: DomainBound,
    pub support: DomainBound,
    pub legal: DomainBound,
}

/// `[os_identity]`: Class B names the operating system sees.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandOsIdentity {
    pub app_bundle_name: String,
    pub macos_bundle_id: String,
    pub macos_daemon_label: String,
    pub macos_agent_label: String,
    pub macos_server_label: String,
    pub macos_netext_bundle_id: String,
    pub macos_esext_bundle_id: String,
    pub windows_service_prefix: String,
    pub windows_daemon_service: String,
    pub windows_engine_service: String,
    pub windows_uplink_service: String,
    pub windows_proxy_service: String,
    pub windows_program_dir: String,
    pub windows_data_dir: String,
    pub windows_driver_altitude: String,
    pub windows_wsl_vsock_port: String,
    /// Where the guest helper is mounted and named inside the WSL VM.
    pub windows_wsl_guest_path: String,
    /// Folder next to the WSL plug-in that holds the guest helper on the host.
    pub windows_wsl_guest_install_dir: String,
    pub windows_msi_upgrade_code: String,
    /// Package identity `Name` of the per-user MSIX (design/24 section 3).
    pub windows_package_name: String,
    pub windows_etw_session_name: String,
    pub windows_etw_session_guid: String,
    pub linux_systemd_unit_prefix: String,
    pub linux_service_user: String,
    pub linux_engine_user: String,
    pub linux_uplink_user: String,
    pub unix_uid: u32,
    pub unix_gid: u32,
}

/// `[display]`: Class C strings a person reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandDisplay {
    pub name: String,
    pub tagline: String,
    pub vendor: String,
    pub privacy_notice_title: String,
}

/// `[windows_display]`: Class B/C display strings and WFP rule names for Windows components.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandWindowsDisplay {
    pub wfp_provider_name: String,
    pub wfp_provider_description: String,
    pub wfp_sublayer_name: String,
    pub wfp_sublayer_description: String,
    pub wfp_rule_description: String,
    pub wfp_session_egress_block: String,
    pub wfp_session_proxy_permit: String,
    pub wfp_session_console_loopback_block: String,
    pub wfp_session_inbound_block: String,
    pub wfp_service_egress_block: String,
    pub amsi_display_name: String,
}

/// `[links]`: display-only Class C links (design/36: never an endpoint a program calls).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandLinks {
    pub homepage: String,
    pub docs: String,
    pub status: String,
}

/// `[assets]`: repository-relative paths of the brand's images.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandAssets {
    pub logo_light: String,
    pub logo_dark: String,
    pub hero_light: String,
    pub hero_dark: String,
    pub icon_desktop_png: String,
    pub favicon_console_png: String,
    pub favicon_operator_png: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandTokens {
    pub palette_light: String,
    pub palette_dark: String,
    pub accent: String,
    pub accent_dark: String,
    pub surface_light: String,
    pub surface_dark: String,
    pub font_sans: String,
    pub font_mono: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandLegal {
    pub copyright_holder: String,
    pub licence: String,
    pub entity: String,
    pub attribution_required: bool,
}

/// The two directory names the data-directory resolver needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrandDataDirs {
    pub namespace: String,
    pub windows_data_dir: String,
}

impl BrandManifest {
    #[must_use]
    pub fn data_dirs(&self) -> BrandDataDirs {
        BrandDataDirs {
            namespace: self.identity.namespace.clone(),
            windows_data_dir: self.os_identity.windows_data_dir.clone(),
        }
    }

    /// The Windows services the installer creates (`deploy/packaging/wix/Package.wxs`), in the
    /// order a client probes them. Only these names are trusted to host the product's pipe.
    #[must_use]
    pub fn windows_scm_services(&self) -> Vec<String> {
        let os = &self.os_identity;
        vec![
            os.windows_daemon_service.clone(),
            os.windows_engine_service.clone(),
            os.windows_uplink_service.clone(),
            os.windows_proxy_service.clone(),
        ]
    }

    /// Registry subkey under `HKLM` where the Windows installer stores product settings
    /// (`deploy/packaging/wix/generate-services-wxi.mjs`: `SOFTWARE\<compact product name>`).
    #[must_use]
    pub fn windows_product_registry_subkey(&self) -> Option<String> {
        let compact: String = self
            .identity
            .product_name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        (!compact.is_empty()).then(|| format!("SOFTWARE\\{compact}"))
    }

    /// Registry subkey under `HKLM` where an administrator's policy for this product lives
    /// (Group Policy, Intune or any registry-based manager): `SOFTWARE\Policies\<compact product name>`.
    #[must_use]
    pub fn windows_policy_registry_subkey(&self) -> Option<String> {
        self.windows_product_registry_subkey().and_then(|product| {
            product
                .strip_prefix("SOFTWARE\\")
                .map(|name| format!("SOFTWARE\\Policies\\{name}"))
        })
    }
}
