// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The names the hook needs from the brand manifest (design/36 section 2).

use std::path::PathBuf;
use std::sync::OnceLock;

use grdr_schema::{BrandError, BrandManifest};

static BRAND_CACHE: OnceLock<Result<HookBrandConfig, BrandError>> = OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookBrandConfig {
    pub namespace: String,
    pub product_name: String,
    pub short_name: String,
    pub windows_data_dir: String,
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
            scm_services: brand.windows_scm_services(),
        }
    }

    #[must_use]
    pub fn protected_run_dirs(&self) -> Vec<PathBuf> {
        vec![
            PathBuf::from(format!("/run/{}", self.namespace)),
            PathBuf::from(format!("/Library/Application Support/{}", self.namespace)),
            grdr_wire::data_dirs::state_dir(grdr_wire::peer_auth::Profile::Protected),
        ]
    }

    #[must_use]
    pub fn windows_scm_services(&self) -> Vec<String> {
        self.scm_services.clone()
    }
}
