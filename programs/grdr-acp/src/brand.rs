// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Windows service names `grdr-acp` probes, from the brand manifest.

#[cfg(windows)]
pub(crate) fn windows_scm_services() -> Vec<String> {
    grdr_schema::brand::embedded()
        .map(grdr_schema::BrandManifest::windows_scm_services)
        .unwrap_or_default()
}
