// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The names the tray shows and the install locations it probes, from the brand manifest.

use grdr_schema::BrandManifest;

use crate::ipc::TrayError;

pub fn tray_brand() -> Result<&'static BrandManifest, TrayError> {
    grdr_schema::brand::embedded().map_err(|err| TrayError::DaemonIpc(err.to_string()))
}

/// The lowercase short name used in Unix install paths (`/run/<name>`, `/var/lib/<name>`).
#[must_use]
pub fn unix_dir_name(brand: &BrandManifest) -> String {
    brand.identity.short_name.to_ascii_lowercase()
}
