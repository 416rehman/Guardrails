// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Brand metadata helpers for `grdr-hook` backed by `grdr-wire` and `grdr-schema`.

use std::path::PathBuf;
use std::sync::OnceLock;

use grdr_wire::data_dirs::{brand_data_dirs, state_dir};
use grdr_wire::load_embedded_brand_display;
use grdr_wire::peer_auth::Profile;
use grdr_wire::windows_identity::{DeclaredWindowsIdentities, declared_scm_probe_names};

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
            let ids = DeclaredWindowsIdentities::embedded().ok();
            Self {
                namespace: display
                    .as_ref()
                    .map(|d| d.namespace.clone())
                    .or_else(|| dirs.as_ref().map(|d| d.namespace.clone()))
                    .unwrap_or_default(),
                product_name: display
                    .as_ref()
                    .map(|d| d.product_name.clone())
                    .unwrap_or_default(),
                short_name: display
                    .as_ref()
                    .map(|d| d.short_name.clone())
                    .or_else(|| ids.map(|i| i.short_name.clone()))
                    .unwrap_or_default(),
                windows_data_dir: dirs
                    .as_ref()
                    .map(|d| d.windows_data_dir.clone())
                    .or_else(|| ids.map(|i| i.windows_data_dir.clone()))
                    .unwrap_or_default(),
                windows_daemon_service: ids
                    .and_then(|i| i.daemon())
                    .map(|d| d.service_name.clone())
                    .unwrap_or_default(),
            }
        })
    }

    #[must_use]
    pub fn protected_run_dirs(&self) -> Vec<PathBuf> {
        if self.namespace.is_empty() {
            return Vec::new();
        }
        vec![
            PathBuf::from(format!("/run/{}", self.namespace)),
            PathBuf::from(format!("/Library/Application Support/{}", self.namespace)),
            state_dir(Profile::Protected),
        ]
    }

    #[must_use]
    pub fn windows_scm_services(&self) -> Vec<String> {
        declared_scm_probe_names().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_hook_brand_loads_from_manifests_and_shared_scm_probes() {
        let brand = HookBrandConfig::embedded();
        assert!(!brand.namespace.is_empty());
        assert!(!brand.product_name.is_empty());
        assert!(!brand.short_name.is_empty());
        assert!(!brand.windows_data_dir.is_empty());
        assert!(!brand.windows_daemon_service.is_empty());
        assert_eq!(
            brand.windows_scm_services(),
            declared_scm_probe_names().expect("declared scm probe names")
        );
    }
}
