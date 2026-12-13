// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Brand metadata helpers for `grdr-hook` backed by `grdr-wire` and `grdr-schema`.

use std::path::PathBuf;
use std::sync::OnceLock;

use grdr_wire::data_dirs::{brand_data_dirs, parse_brand_data_dirs_toml, state_dir};
use grdr_wire::peer_auth::Profile;
use grdr_wire::windows_identity::{DeclaredWindowsIdentities, declared_scm_probe_names};
use grdr_wire::{
    load_embedded_brand_display, load_embedded_brand_windows, parse_brand_display_toml,
    parse_brand_windows_toml,
};

static BRAND_CACHE: OnceLock<HookBrandConfig> = OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookBrandConfig {
    pub namespace: String,
    pub product_name: String,
    pub short_name: String,
    pub windows_data_dir: String,
    pub windows_daemon_service: String,
}

impl HookBrandConfig {
    #[must_use]
    pub fn embedded() -> &'static Self {
        BRAND_CACHE.get_or_init(|| {
            let display = load_embedded_brand_display().ok();
            let dirs = brand_data_dirs();
            let windows = load_embedded_brand_windows().ok();
            let ids = DeclaredWindowsIdentities::embedded().ok();
            Self {
                namespace: display
                    .as_ref()
                    .map(|d| d.namespace.clone())
                    .or_else(|| dirs.as_ref().map(|d| d.namespace.clone()))
                    .unwrap_or_else(|| "grdr".to_owned()),
                product_name: display
                    .as_ref()
                    .map(|d| d.product_name.clone())
                    .unwrap_or_else(|| "Guardrails ADR".to_owned()),
                short_name: display
                    .as_ref()
                    .map(|d| d.short_name.clone())
                    .or_else(|| ids.map(|i| i.short_name.clone()))
                    .unwrap_or_else(|| "Guardrails".to_owned()),
                windows_data_dir: dirs
                    .as_ref()
                    .map(|d| d.windows_data_dir.clone())
                    .or_else(|| ids.map(|i| i.windows_data_dir.clone()))
                    .unwrap_or_else(|| "grdr".to_owned()),
                windows_daemon_service: ids
                    .and_then(|i| i.daemon())
                    .map(|d| d.service_name.clone())
                    .or_else(|| windows.map(|w| w.daemon_service))
                    .unwrap_or_else(|| "grdr-daemon".to_owned()),
            }
        })
    }

    #[must_use]
    pub fn from_toml_str(raw: &str) -> Self {
        let display = parse_brand_display_toml(raw).ok();
        let dirs = parse_brand_data_dirs_toml(raw);
        let windows = parse_brand_windows_toml(raw).ok();
        Self {
            namespace: display
                .as_ref()
                .map(|d| d.namespace.clone())
                .or_else(|| dirs.as_ref().map(|d| d.namespace.clone()))
                .unwrap_or_else(|| "grdr".to_owned()),
            product_name: display
                .as_ref()
                .map(|d| d.product_name.clone())
                .unwrap_or_else(|| "Guardrails ADR".to_owned()),
            short_name: display
                .as_ref()
                .map(|d| d.short_name.clone())
                .unwrap_or_else(|| "Guardrails".to_owned()),
            windows_data_dir: dirs
                .map(|d| d.windows_data_dir)
                .unwrap_or_else(|| "grdr".to_owned()),
            windows_daemon_service: windows
                .map(|w| w.daemon_service)
                .unwrap_or_else(|| "grdr-daemon".to_owned()),
        }
    }

    #[must_use]
    pub fn protected_run_dirs(&self) -> Vec<PathBuf> {
        vec![
            PathBuf::from(format!("/run/{}", self.namespace)),
            PathBuf::from(format!("/Library/Application Support/{}", self.namespace)),
            state_dir(Profile::Protected),
        ]
    }

    #[must_use]
    pub fn windows_scm_services(&self) -> Vec<String> {
        declared_scm_probe_names().unwrap_or_else(|_| vec![self.windows_daemon_service.clone()])
    }
}
