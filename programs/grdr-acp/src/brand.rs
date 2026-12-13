// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Brand metadata helpers for `grdr-acp` backed by `grdr-wire`.

use std::sync::OnceLock;

use grdr_wire::data_dirs::brand_data_dirs;
use grdr_wire::windows_identity::{DeclaredWindowsIdentities, declared_scm_probe_names};

static BRAND_CACHE: OnceLock<AcpBrandConfig> = OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AcpBrandConfig {
    pub namespace: String,
    pub short_name: String,
    pub windows_data_dir: String,
    pub windows_daemon_service: String,
}

impl AcpBrandConfig {
    pub(crate) fn embedded() -> &'static Self {
        BRAND_CACHE.get_or_init(|| {
            let dirs = brand_data_dirs();
            let ids = DeclaredWindowsIdentities::embedded().ok();
            let namespace = dirs
                .as_ref()
                .map_or_else(|| "grdr".to_owned(), |d| d.namespace.clone());
            let windows_data_dir = dirs
                .as_ref()
                .map(|d| d.windows_data_dir.clone())
                .or_else(|| ids.map(|i| i.windows_data_dir.clone()))
                .unwrap_or_else(|| "grdr".to_owned());
            let short_name = ids
                .map(|i| i.short_name.clone())
                .unwrap_or_else(|| "Guardrails".to_owned());
            let windows_daemon_service = ids
                .and_then(|i| i.daemon())
                .map(|d| d.service_name.clone())
                .unwrap_or_else(|| "grdr-daemon".to_owned());
            Self {
                namespace,
                short_name,
                windows_data_dir,
                windows_daemon_service,
            }
        })
    }

    #[cfg(windows)]
    pub(crate) fn windows_scm_services(&self) -> Vec<String> {
        declared_scm_probe_names().unwrap_or_else(|_| vec![self.windows_daemon_service.clone()])
    }
}
