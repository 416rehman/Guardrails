// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::brand::{BRAND_MANIFEST_RAW, quoted_values};

/// Windows identity values from `[os_identity]`. They are required by the Windows sensor
/// and native components, so they are parsed apart from the display strings every product
/// consumer reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandWindowsIdentity {
    pub driver_altitude: String,
    pub daemon_service: String,
    pub wsl_vsock_port: String,
    /// Where the guest helper is mounted and named inside the WSL VM.
    pub wsl_guest_path: String,
    /// Folder next to the WSL plug-in that holds the guest helper on the host.
    pub wsl_guest_install_dir: String,
    pub etw_session_name: String,
    pub etw_session_guid: String,
    pub display: WindowsDisplayStrings,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsDisplayStrings {
    pub wfp_provider_name: String,
    pub wfp_provider_description: String,
    pub wfp_sublayer_name: String,
    pub wfp_sublayer_description: String,
    pub wfp_rule_description: String,
    pub wfp_rule_names: WfpRuleNames,
    pub amsi_display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpRuleNames {
    pub session_egress_block: String,
    pub session_proxy_permit: String,
    pub session_console_loopback_block: String,
    pub session_inbound_block: String,
    pub service_egress_block: String,
}

pub fn load_embedded_brand_windows() -> Result<BrandWindowsIdentity, String> {
    parse_brand_windows_toml(BRAND_MANIFEST_RAW)
}

pub fn parse_brand_windows_toml(raw: &str) -> Result<BrandWindowsIdentity, String> {
    let values = quoted_values(raw)?;
    let required = |wanted_section: &str, key: &str| {
        values
            .iter()
            .find(|(section, name, _)| section == wanted_section && name == key)
            .map(|(_, _, value)| value.clone())
            .filter(|value| !value.trim().is_empty() && !value.contains('\0'))
            .ok_or_else(|| format!("brand manifest requires a non-empty {wanted_section}.{key}"))
    };
    let identity = |key| required("os_identity", key);
    let display = |key| required("windows_display", key);
    Ok(BrandWindowsIdentity {
        driver_altitude: identity("windows_driver_altitude")?,
        daemon_service: identity("windows_daemon_service")?,
        wsl_vsock_port: identity("windows_wsl_vsock_port")?,
        wsl_guest_path: identity("windows_wsl_guest_path")?,
        wsl_guest_install_dir: identity("windows_wsl_guest_install_dir")?,
        etw_session_name: identity("windows_etw_session_name")?,
        etw_session_guid: identity("windows_etw_session_guid")?,
        display: WindowsDisplayStrings {
            wfp_provider_name: display("wfp_provider_name")?,
            wfp_provider_description: display("wfp_provider_description")?,
            wfp_sublayer_name: display("wfp_sublayer_name")?,
            wfp_sublayer_description: display("wfp_sublayer_description")?,
            wfp_rule_description: display("wfp_rule_description")?,
            wfp_rule_names: WfpRuleNames {
                session_egress_block: display("wfp_session_egress_block")?,
                session_proxy_permit: display("wfp_session_proxy_permit")?,
                session_console_loopback_block: display("wfp_session_console_loopback_block")?,
                session_inbound_block: display("wfp_session_inbound_block")?,
                service_egress_block: display("wfp_service_egress_block")?,
            },
            amsi_display_name: display("amsi_display_name")?,
        },
    })
}

#[cfg(test)]
mod windows_identity_tests {
    use super::*;
    use crate::brand::parse_brand_display_toml;

    const MANIFEST: &str = r#"
[identity]
product_name = "Example"
[os_identity]
windows_driver_altitude = "370500"
windows_daemon_service = "ex-daemon"
windows_wsl_vsock_port = "4242"
windows_wsl_guest_path = "/mnt/wsl/ex-guest/ex-wsl-guest"
windows_wsl_guest_install_dir = "guest"
windows_etw_session_name = "Example Trace"
windows_etw_session_guid = "62379ff7-57b2-4a90-abf4-6b0d36aba041"
[windows_display]
wfp_provider_name = "Example Provider"
wfp_provider_description = "Example Provider Description"
wfp_sublayer_name = "Example Sublayer"
wfp_sublayer_description = "Example Sublayer Description"
wfp_rule_description = "Example Rule Description"
wfp_session_egress_block = "Example Egress Block"
wfp_session_proxy_permit = "Example Proxy Permit"
wfp_session_console_loopback_block = "Example Console Block"
wfp_session_inbound_block = "Example Inbound Block"
wfp_service_egress_block = "Example Service Block"
amsi_display_name = "Example Script Scanner"
"#;

    #[test]
    fn windows_identity_is_read_without_the_display_strings_needing_it() {
        let windows = parse_brand_windows_toml(MANIFEST).expect("windows identity");
        assert_eq!(windows.driver_altitude, "370500");
        assert_eq!(windows.daemon_service, "ex-daemon");
        assert_eq!(windows.wsl_vsock_port, "4242");
        assert_eq!(windows.wsl_guest_path, "/mnt/wsl/ex-guest/ex-wsl-guest");
        assert_eq!(windows.wsl_guest_install_dir, "guest");
        assert_eq!(windows.etw_session_name, "Example Trace");
        assert_eq!(
            windows.etw_session_guid,
            "62379ff7-57b2-4a90-abf4-6b0d36aba041"
        );
        assert_eq!(windows.display.wfp_provider_name, "Example Provider");
        assert_eq!(windows.display.wfp_sublayer_name, "Example Sublayer");
        assert_eq!(
            windows.display.wfp_rule_names.session_egress_block,
            "Example Egress Block"
        );
        assert_eq!(
            windows.display.wfp_rule_names.session_inbound_block,
            "Example Inbound Block"
        );
        assert_eq!(windows.display.amsi_display_name, "Example Script Scanner");
        let display = parse_brand_display_toml("[identity]\nproduct_name = \"Example\"\n")
            .expect("display strings need no windows keys");
        assert_eq!(display.product_name, "Example");
    }

    #[test]
    fn a_missing_windows_key_names_the_key() {
        let err = parse_brand_windows_toml("[os_identity]\nwindows_daemon_service = \"x\"\n")
            .expect_err("missing altitude");
        assert!(err.contains("windows_driver_altitude"), "{err}");
    }

    #[test]
    fn a_whitespace_only_or_nul_key_is_refused() {
        let with_blank = MANIFEST.replace("Example Script Scanner", "   ");
        let err = parse_brand_windows_toml(&with_blank).expect_err("blank display name");
        assert!(err.contains("amsi_display_name"), "{err}");

        let with_nul = MANIFEST.replace("Example Trace", "Example\\u0000Trace");
        let err = parse_brand_windows_toml(&with_nul).expect_err("nul session name");
        assert!(err.contains("windows_etw_session_name"), "{err}");
    }

    #[test]
    fn embedded_manifest_carries_the_windows_identity() {
        assert!(load_embedded_brand_windows().is_ok());
    }
}
