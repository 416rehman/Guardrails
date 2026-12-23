// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The names the hook needs from the brand manifest (design/36 section 2).

use std::path::PathBuf;
use std::sync::OnceLock;

use grdr_schema::{BrandError, BrandManifest};
use grdr_wire::data_dirs::state_dir;
use grdr_wire::peer_auth::Profile;

static BRAND_CACHE: OnceLock<Result<HookBrandConfig, BrandError>> = OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookBrandConfig {
    pub namespace: String,
    pub product_name: String,
    pub short_name: String,
    pub windows_data_dir: String,
    pub windows_daemon_service: String,
    scm_services: Vec<String>,
}

impl HookBrandConfig {
    /// The built-in brand. Callers that cannot read it fail closed: the install counts as
    /// protected and no pipe host is trusted.
    pub fn embedded() -> Result<&'static Self, BrandError> {
        BRAND_CACHE
            .get_or_init(|| grdr_schema::brand::embedded().map(Self::from_manifest))
            .as_ref()
            .map_err(Clone::clone)
    }

    #[must_use]
    pub fn from_manifest(brand: &BrandManifest) -> Self {
        Self {
            namespace: brand.identity.namespace.clone(),
            product_name: brand.identity.product_name.clone(),
            short_name: brand.identity.short_name.clone(),
            windows_data_dir: brand.os_identity.windows_data_dir.clone(),
            windows_daemon_service: brand.os_identity.windows_daemon_service.clone(),
            scm_services: brand.windows_scm_services(),
        }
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
        self.scm_services.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_wire::windows_identity::declared_scm_probe_names;

    #[test]
    fn embedded_hook_brand_loads_from_manifests_and_shared_scm_probes() {
        let brand = HookBrandConfig::embedded().expect("embedded hook brand");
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
