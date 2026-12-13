// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Embedded default resolution and catalogue-driven icon classification helpers.

use crate::InstallProfile;

/// Returns the recommended initial install profile from `contracts/defaults.toml`.
pub(crate) fn default_recommended_profile() -> InstallProfile {
    grdr_schema::defaults::load_embedded_defaults()
        .ok()
        .map(|d| d.config.install.recommended_profile)
        .filter(|p| p.eq_ignore_ascii_case("user"))
        .map_or(InstallProfile::Protected, |_| InstallProfile::User)
}

/// Resolves an icon key from P14 catalogue kind and surface metadata rather than vendor names.
#[must_use]
pub fn resolve_agent_icon_key(catalogue_kind: &str, surfaces: &[String]) -> String {
    let kind = catalogue_kind.trim().to_ascii_lowercase();
    if surfaces
        .iter()
        .any(|s| s.eq_ignore_ascii_case("browser") || s.eq_ignore_ascii_case("cloud"))
        || kind == "cloud"
    {
        return "globe".to_owned();
    }
    if surfaces.iter().any(|s| s.eq_ignore_ascii_case("mcp")) {
        return "route".to_owned();
    }
    if surfaces
        .iter()
        .any(|s| s.eq_ignore_ascii_case("ide") || s.eq_ignore_ascii_case("editor"))
        || kind == "ide"
    {
        return "layers".to_owned();
    }
    if surfaces
        .iter()
        .any(|s| s.eq_ignore_ascii_case("terminal") || s.eq_ignore_ascii_case("cli"))
        || kind == "cli"
    {
        return "nav.test".to_owned();
    }
    "nav.inventory".to_owned()
}
