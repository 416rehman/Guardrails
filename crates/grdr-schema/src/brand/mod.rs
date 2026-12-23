// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The brand manifest `contracts/interface/brand/brand.toml` (`P14`, `D-66`, design/36
//! section 2). This module is the only reader of that file: programs call [`embedded`], build
//! scripts and lints read the file at [`MANIFEST_PATH`] and call [`BrandManifest::parse_source`],
//! and a replacement brand handed in at run time goes through [`BrandManifest::parse`].

mod error;
mod literals;
mod load;
mod manifest;
mod template;
#[cfg(test)]
mod tests;

pub use error::BrandError;
pub use literals::BrandLiteral;
pub use load::{
    BRAND_SCHEMA, MANIFEST_PATH, embedded, is_safe_display_dir_name, is_safe_path_segment,
    is_safe_path_segment_len, is_valid_brand_domain, is_valid_brand_namespace, is_valid_rdns,
    is_valid_semver, schema_base_uri, windows_service_names,
};
pub use manifest::{
    BrandAddresses, BrandAssets, BrandDataDirs, BrandDisplay, BrandHosts, BrandIdentity,
    BrandLegal, BrandLinks, BrandManifest, BrandOsIdentity, BrandTokens, BrandWindowsDisplay,
    DomainBound,
};
