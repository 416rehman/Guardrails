// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Canonical retention presets, privacy ceiling profiles, and their single parser (`D-57`).

use serde::{Deserialize, Serialize};

use crate::ComplyError;

/// Regulatory or baseline retention preset identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RetentionPreset {
    Default,
    EuAiActDeployer,
    PciDss4,
    Hipaa,
    Nydfs500,
    ColoradoAdm,
    SoxItgc,
}

/// Privacy ceiling profile bounding organisation retention days.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrivacyCeilingProfile {
    Standard,
    WorksCouncil,
}

/// Parses a retention preset identifier (the single shared parser across all crates and programs).
pub fn parse_retention_preset(raw: &str) -> Result<RetentionPreset, ComplyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "default" => Ok(RetentionPreset::Default),
        "eu-ai-act-deployer" => Ok(RetentionPreset::EuAiActDeployer),
        "pci-dss-4" => Ok(RetentionPreset::PciDss4),
        "hipaa" => Ok(RetentionPreset::Hipaa),
        "nydfs-500" => Ok(RetentionPreset::Nydfs500),
        "colorado-adm" => Ok(RetentionPreset::ColoradoAdm),
        "sox-itgc" => Ok(RetentionPreset::SoxItgc),
        other => Err(ComplyError::Serialization {
            detail: format!("unknown retention preset `{other}`"),
        }),
    }
}

/// Canonical wire/string name for [`RetentionPreset`].
#[must_use]
pub const fn retention_preset_str(preset: RetentionPreset) -> &'static str {
    match preset {
        RetentionPreset::Default => "default",
        RetentionPreset::EuAiActDeployer => "eu-ai-act-deployer",
        RetentionPreset::PciDss4 => "pci-dss-4",
        RetentionPreset::Hipaa => "hipaa",
        RetentionPreset::Nydfs500 => "nydfs-500",
        RetentionPreset::ColoradoAdm => "colorado-adm",
        RetentionPreset::SoxItgc => "sox-itgc",
    }
}

/// Parses a privacy ceiling profile identifier (`standard` or `works-council`).
pub fn parse_privacy_profile(raw: &str) -> Result<PrivacyCeilingProfile, ComplyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "standard" => Ok(PrivacyCeilingProfile::Standard),
        "works-council" | "works_council" => Ok(PrivacyCeilingProfile::WorksCouncil),
        other => Err(ComplyError::Serialization {
            detail: format!("unknown privacy profile `{other}`"),
        }),
    }
}

/// Canonical wire/string name for [`PrivacyCeilingProfile`].
#[must_use]
pub const fn privacy_profile_str(profile: PrivacyCeilingProfile) -> &'static str {
    match profile {
        PrivacyCeilingProfile::Standard => "standard",
        PrivacyCeilingProfile::WorksCouncil => "works-council",
    }
}
