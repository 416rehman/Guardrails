// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Windows service names `grdr-acp` probes, from the brand manifest.

#[cfg(windows)]
pub(crate) fn windows_scm_services() -> Result<Vec<String>, String> {
    grdr_schema::brand::windows_service_names().map_err(|e| e.to_string())
}
