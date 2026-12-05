// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The names the broker shows, from the brand manifest (`docs/design/26`, design/36 section 2).

use std::path::Path;

use serde::{Deserialize, Serialize};

use grdr_model::CodedError;
use grdr_ports::LocalFsPort;
use grdr_schema::BrandManifest;

const MAX_BRAND_TOML_BYTES: u64 = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerBrand {
    pub product_name: String,
    pub short_name: String,
    pub namespace: String,
}

impl Default for BrokerBrand {
    fn default() -> Self {
        Self::workspace_default()
    }
}

impl BrokerBrand {
    /// The built-in brand. The generated string table carries the same names when the embedded
    /// manifest cannot be read.
    #[must_use]
    pub fn workspace_default() -> Self {
        grdr_schema::brand::embedded().map_or_else(
            |_| Self {
                product_name: grdr_strings::BRAND_NAME.to_owned(),
                short_name: grdr_strings::BRAND_SHORT_NAME.to_owned(),
                namespace: String::new(),
            },
            Self::from_manifest,
        )
    }

    #[must_use]
    pub fn from_manifest(brand: &BrandManifest) -> Self {
        Self {
            product_name: brand.identity.product_name.clone(),
            short_name: brand.identity.short_name.clone(),
            namespace: brand.identity.namespace.clone(),
        }
    }

    /// The built-in brand shown under another product name (a co-brand).
    #[must_use]
    pub fn with_product_name(product_name: impl Into<String>) -> Self {
        let name = product_name.into();
        Self {
            product_name: name.clone(),
            short_name: name,
            ..Self::workspace_default()
        }
    }

    pub fn from_brand_toml_file(path: &Path, fs: &dyn LocalFsPort) -> Result<Self, CodedError> {
        let raw = fs
            .read_bounded_regular_string(path, MAX_BRAND_TOML_BYTES)
            .map_err(|e| {
                CodedError::new(
                    "GRDR-BRK-0005",
                    format!("unsafe or oversized brand manifest {}: {e}", path.display()),
                    "Use a regular non-symlink brand.toml manifest under 64 KiB.",
                )
            })?;
        Self::from_brand_toml_str(&raw)
    }

    pub fn from_brand_toml_str(raw: &str) -> Result<Self, CodedError> {
        let brand = BrandManifest::parse(raw).map_err(|err| {
            CodedError::new(
                "GRDR-BRK-0005",
                err.to_string(),
                "Start from the shipped brand.toml and change only its Class B and C values.",
            )
        })?;
        Ok(Self::from_manifest(&brand))
    }
}
