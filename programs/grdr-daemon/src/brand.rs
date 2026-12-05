// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The daemon's names from the brand manifest, and the host name it reports.

pub(crate) struct BrandIdentity {
    pub(crate) short_name: &'static str,
    #[cfg(windows)]
    pub(crate) windows_daemon_service: &'static str,
}

pub(crate) fn brand_identity() -> Result<BrandIdentity, String> {
    let brand = grdr_schema::brand::embedded().map_err(|err| err.to_string())?;
    Ok(BrandIdentity {
        short_name: &brand.identity.short_name,
        #[cfg(windows)]
        windows_daemon_service: &brand.os_identity.windows_daemon_service,
    })
}

pub(crate) fn platform_hostname() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME", "HOST"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    #[cfg(unix)]
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    std::env::consts::OS.to_owned()
}
