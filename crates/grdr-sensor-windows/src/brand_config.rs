// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;

const ENV_PROXY_PORT: &str = "GRDR_PROXY_PORT";
const ENV_WSL_GUEST_BIN: &str = "GRDR_WSL_GUEST_BIN";
const ENV_AMSI_PIPE_NAME: &str = "GRDR_AMSI_PIPE_NAME";
const ENV_WSL_ENROLL_PIPE_NAME: &str = "GRDR_WSL_ENROLL_PIPE_NAME";
const ENV_DRIVER_ALTITUDE: &str = "GRDR_DRIVER_ALTITUDE";
const ACTIVITY_MONITOR_ALTITUDE_MIN: u32 = 360_000;
const ACTIVITY_MONITOR_ALTITUDE_MAX: u32 = 389_999;
const DEFAULT_ACTIVITY_MONITOR_ALTITUDE: &str = "370500";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsBrandConfig {
    pub namespace: String,
    pub product_name: String,
    pub short_name: String,
    pub windows_program_dir: String,
    pub wfp_provider_name: String,
    pub wfp_provider_description: String,
    pub wfp_sublayer_name: String,
    pub wfp_sublayer_description: String,
    pub wfp_rule_description: String,
    pub amsi_display_name: String,
    pub amsi_pipe_name: String,
    pub amsi_lineage_map_name: String,
    pub wsl_enroll_pipe_name: String,
    pub wsl_guest_rel_path: String,
    pub driver_altitude: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpRuntimeConfig {
    pub proxy_port: u16,
    pub console_port: Option<u16>,
    pub provider_name: String,
    pub sublayer_name: String,
}

impl WindowsBrandConfig {
    pub fn from_manifest() -> Result<Self, WindowsSensorError> {
        let display =
            grdr_schema::load_embedded_brand_display().map_err(WindowsSensorError::Containment)?;
        let ns_cap = capitalize_ascii(&display.namespace);
        let default_amsi_pipe = format!(r"\\.\pipe\{}-amsi-eval", display.namespace);
        let default_wsl_pipe = format!(r"\\.\pipe\{}-wsl-enroll", display.namespace);
        let default_guest = format!("/usr/local/libexec/{}/wsl-guest", display.namespace);

        Ok(Self {
            wfp_provider_name: display.product_name.clone(),
            wfp_provider_description: format!(
                "{} network containment provider",
                display.product_name
            ),
            wfp_sublayer_name: format!("{} Session Containment", display.short_name),
            wfp_sublayer_description: format!(
                "Dedicated high-weight {} containment sublayer",
                display.short_name
            ),
            wfp_rule_description: format!("{} session containment rule", display.short_name),
            amsi_display_name: format!("{} AMSI Provider", display.product_name),
            amsi_pipe_name: read_nonempty_env(ENV_AMSI_PIPE_NAME).unwrap_or(default_amsi_pipe),
            amsi_lineage_map_name: format!(r"Global\{ns_cap}AmsiLineageBitmapV1"),
            wsl_enroll_pipe_name: read_nonempty_env(ENV_WSL_ENROLL_PIPE_NAME)
                .unwrap_or(default_wsl_pipe),
            wsl_guest_rel_path: read_nonempty_env(ENV_WSL_GUEST_BIN).unwrap_or(default_guest),
            driver_altitude: read_validated_altitude(),
            namespace: display.namespace,
            product_name: display.product_name,
            short_name: display.short_name,
            windows_program_dir: display.windows_program_dir,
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

fn read_validated_altitude() -> String {
    if let Some(raw) = read_nonempty_env(ENV_DRIVER_ALTITUDE)
        && let Ok(num) = raw.parse::<u32>()
        && (ACTIVITY_MONITOR_ALTITUDE_MIN..=ACTIVITY_MONITOR_ALTITUDE_MAX).contains(&num)
    {
        return raw;
    }
    DEFAULT_ACTIVITY_MONITOR_ALTITUDE.to_string()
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
        let alt: u32 = cfg.driver_altitude.parse().expect("numeric altitude");
        assert!((ACTIVITY_MONITOR_ALTITUDE_MIN..=ACTIVITY_MONITOR_ALTITUDE_MAX).contains(&alt));
    }

    #[test]
    fn resolve_runtime_proxy_port_validates_explicit_and_rejects_zero() {
        assert_eq!(resolve_runtime_proxy_port(Some(24080)).unwrap(), 24080);
        assert!(resolve_runtime_proxy_port(Some(0)).is_err());
    }
}
