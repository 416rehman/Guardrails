// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;
use crate::driver_seam::validate_driver_altitude;

const ENV_PROXY_PORT: &str = "GRDR_PROXY_PORT";
const ENV_AMSI_PIPE_NAME: &str = "GRDR_AMSI_PIPE_NAME";
const ENV_WSL_ENROLL_PIPE_NAME: &str = "GRDR_WSL_ENROLL_PIPE_NAME";
const ENV_DRIVER_ALTITUDE: &str = "GRDR_DRIVER_ALTITUDE";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsBrandConfig {
    pub namespace: String,
    pub product_name: String,
    pub short_name: String,
    pub windows_program_dir: String,
    pub daemon_service_name: String,
    pub wsl_vsock_port: u32,
    pub wfp_provider_name: String,
    pub wfp_provider_description: String,
    pub wfp_sublayer_name: String,
    pub wfp_sublayer_description: String,
    pub wfp_rule_description: String,
    pub amsi_display_name: String,
    pub amsi_pipe_name: String,
    pub amsi_lineage_map_name: String,
    pub wsl_enroll_pipe_name: String,
    pub wsl_guest_layout: WslGuestLayout,
    pub wsl_guest_install_dir: String,
    pub driver_altitude: String,
}

/// Where the guest helper sits inside the WSL VM, split from the one manifest path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslGuestLayout {
    pub mount_dir: String,
    pub mount_name: String,
    pub file_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpRuntimeConfig {
    pub proxy_port: u16,
    pub console_port: Option<u16>,
    pub provider_name: String,
    pub sublayer_name: String,
}

impl WslGuestLayout {
    fn parse(path: &str) -> Result<Self, WindowsSensorError> {
        let invalid = || {
            WindowsSensorError::Enroll(format!(
                "WSL guest path `{path}` must be an absolute path of a mount folder and a file"
            ))
        };
        let (mount_dir, file_name) = path.rsplit_once('/').ok_or_else(invalid)?;
        let (_, mount_name) = mount_dir.rsplit_once('/').ok_or_else(invalid)?;
        let valid = path.starts_with('/')
            && !path.contains("..")
            && path.chars().all(|c| c.is_ascii_graphic())
            && !mount_name.is_empty()
            && !file_name.is_empty();
        if !valid {
            return Err(invalid());
        }
        Ok(Self {
            mount_dir: mount_dir.to_string(),
            mount_name: mount_name.to_string(),
            file_name: file_name.to_string(),
        })
    }

    pub fn guest_path(&self) -> String {
        format!("{}/{}", self.mount_dir, self.file_name)
    }
}

impl WindowsBrandConfig {
    pub fn from_manifest() -> Result<Self, WindowsSensorError> {
        Self::build(read_nonempty_env)
    }

    /// Manifest values only. Native components that load into other processes use this
    /// form so an environment variable in that process cannot redirect them.
    pub fn from_manifest_defaults() -> Result<Self, WindowsSensorError> {
        Self::build(|_| None)
    }

    fn build(env: impl Fn(&str) -> Option<String>) -> Result<Self, WindowsSensorError> {
        let brand = grdr_schema::brand::embedded()
            .map_err(|err| WindowsSensorError::Containment(err.to_string()))?;
        let identity = &brand.identity;
        let windows = &brand.os_identity;
        let ns_cap = capitalize_ascii(&identity.namespace);
        let default_amsi_pipe = format!(r"\\.\pipe\{}-amsi-eval", identity.namespace);
        let default_wsl_pipe = format!(r"\\.\pipe\{}-wsl-enroll", identity.namespace);

        let wsl_vsock_port = windows.windows_wsl_vsock_port.parse::<u32>().map_err(|_| {
            WindowsSensorError::Enroll(format!(
                "invalid WSL vsock port `{}`",
                windows.windows_wsl_vsock_port
            ))
        })?;

        let win_display = &brand.windows_display;
        Ok(Self {
            wfp_provider_name: win_display.wfp_provider_name.clone(),
            wfp_provider_description: win_display.wfp_provider_description.clone(),
            wfp_sublayer_name: win_display.wfp_sublayer_name.clone(),
            wfp_sublayer_description: win_display.wfp_sublayer_description.clone(),
            wfp_rule_description: win_display.wfp_rule_description.clone(),
            amsi_display_name: win_display.amsi_display_name.clone(),
            amsi_pipe_name: env(ENV_AMSI_PIPE_NAME).unwrap_or(default_amsi_pipe),
            amsi_lineage_map_name: format!(r"Global\{ns_cap}AmsiLineageBitmapV1"),
            wsl_enroll_pipe_name: env(ENV_WSL_ENROLL_PIPE_NAME).unwrap_or(default_wsl_pipe),
            wsl_guest_layout: WslGuestLayout::parse(&windows.windows_wsl_guest_path)?,
            wsl_guest_install_dir: windows.windows_wsl_guest_install_dir.clone(),
            driver_altitude: resolve_driver_altitude(
                env(ENV_DRIVER_ALTITUDE),
                &windows.windows_driver_altitude,
            )?,
            namespace: identity.namespace.clone(),
            product_name: identity.product_name.clone(),
            short_name: identity.short_name.clone(),
            windows_program_dir: windows.windows_program_dir.clone(),
            daemon_service_name: windows.windows_daemon_service.clone(),
            wsl_vsock_port,
        })
    }

    pub fn wfp_runtime_config(
        &self,
        proxy_port: u16,
        console_port: Option<u16>,
    ) -> WfpRuntimeConfig {
        WfpRuntimeConfig {
            proxy_port,
            console_port,
            provider_name: self.wfp_provider_name.clone(),
            sublayer_name: self.wfp_sublayer_name.clone(),
        }
    }
}

pub fn load_windows_brand_config() -> Result<WindowsBrandConfig, WindowsSensorError> {
    WindowsBrandConfig::from_manifest()
}

pub fn resolve_runtime_proxy_port(explicit_port: Option<u16>) -> Result<u16, WindowsSensorError> {
    if let Some(port) = explicit_port {
        if port == 0 {
            return Err(WindowsSensorError::Wfp(
                "explicit proxy_port must be non-zero".into(),
            ));
        }
        return Ok(port);
    }
    if let Some(raw) = read_nonempty_env(ENV_PROXY_PORT) {
        let parsed = raw.parse::<u16>().map_err(|_| {
            WindowsSensorError::Wfp(format!("invalid {ENV_PROXY_PORT} value `{raw}`"))
        })?;
        if parsed == 0 {
            return Err(WindowsSensorError::Wfp(format!(
                "{ENV_PROXY_PORT} must be non-zero"
            )));
        }
        return Ok(parsed);
    }
    #[cfg(windows)]
    if let Ok(cfg) = load_windows_brand_config()
        && let Some(reg_port) = read_registry_proxy_port(&cfg.product_name)
        && reg_port != 0
    {
        return Ok(reg_port);
    }
    Err(WindowsSensorError::Wfp(format!(
        "proxy port is unconfigured; pass explicit proxy_port or set {ENV_PROXY_PORT}"
    )))
}

fn read_nonempty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_driver_altitude(
    override_altitude: Option<String>,
    manifest_altitude: &str,
) -> Result<String, WindowsSensorError> {
    let candidate = override_altitude.unwrap_or_else(|| manifest_altitude.to_string());
    validate_driver_altitude(&candidate)?;
    Ok(candidate)
}

fn capitalize_ascii(raw: &str) -> String {
    let mut chars = raw.chars();
    match chars.next() {
        Some(first) => {
            let mut out = first.to_uppercase().to_string();
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

#[cfg(windows)]
fn read_registry_proxy_port(product_name: &str) -> Option<u16> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
    };

    let subkey: Vec<u16> = format!(r"SOFTWARE\{product_name}\Config")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val_name: Vec<u16> = "ProxyPort"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut val_type: u32 = 0;
    let mut data: u32 = 0;
    let mut data_size: u32 = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    #[allow(
        unsafe_code,
        reason = "Read configured ProxyPort DWORD from HKLM product config key."
    )]
    // SAFETY: subkey and val_name are NUL-terminated UTF-16 and data points to stack u32.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            val_name.as_ptr(),
            RRF_RT_REG_DWORD,
            &mut val_type,
            (&mut data as *mut u32).cast(),
            &mut data_size,
        )
    };
    if rc == 0 {
        u16::try_from(data).ok().filter(|&p| p != 0)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_windows_brand_config_from_manifest_without_hardcoded_literals() {
        let cfg = load_windows_brand_config().expect("brand manifest load");
        assert!(!cfg.product_name.is_empty());
        assert!(!cfg.namespace.is_empty());
        assert!(cfg.amsi_pipe_name.contains(&cfg.namespace));
        assert!(cfg.wsl_enroll_pipe_name.contains(&cfg.namespace));
        assert!(!cfg.wfp_provider_name.is_empty());
        assert!(!cfg.wfp_sublayer_name.is_empty());
        assert!(!cfg.wfp_rule_description.is_empty());
        assert!(!cfg.amsi_display_name.is_empty());
        assert!(validate_driver_altitude(&cfg.driver_altitude).is_ok());
    }

    #[test]
    fn guest_layout_is_split_from_the_one_manifest_path() {
        let layout = WslGuestLayout::parse("/mnt/wsl/ns-guest/ns-wsl-guest").expect("layout");
        assert_eq!(layout.mount_dir, "/mnt/wsl/ns-guest");
        assert_eq!(layout.mount_name, "ns-guest");
        assert_eq!(layout.file_name, "ns-wsl-guest");
        assert_eq!(layout.guest_path(), "/mnt/wsl/ns-guest/ns-wsl-guest");
        for bad in ["", "guest", "guest/file", "/file", "/a/../b/file", "/a/b/"] {
            assert!(WslGuestLayout::parse(bad).is_err(), "{bad}");
        }
        let cfg = load_windows_brand_config().expect("brand manifest load");
        assert_eq!(cfg.wsl_guest_layout.mount_name, "grdr-guest");
    }

    #[test]
    fn resolve_runtime_proxy_port_validates_explicit_and_rejects_zero() {
        assert_eq!(resolve_runtime_proxy_port(Some(24080)).unwrap(), 24080);
        assert!(resolve_runtime_proxy_port(Some(0)).is_err());
    }
}
