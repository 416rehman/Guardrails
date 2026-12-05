// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The names the tray shows, from the brand manifest.

use grdr_schema::BrandManifest;

use crate::ipc::TrayError;

pub fn tray_brand() -> Result<&'static BrandManifest, TrayError> {
    grdr_schema::brand::embedded().map_err(|err| TrayError::DaemonIpc(err.to_string()))
}
