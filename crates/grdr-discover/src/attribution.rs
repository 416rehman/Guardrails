// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared-host attribution policy enums and evidence grades (`docs/design/06`).

use grdr_model::ApprovalGrade;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGrade {
    Grade0 = 0,
    Grade1 = 1,
    Grade2 = 2,
    Grade3 = 3,
    Grade4 = 4,
}

impl EvidenceGrade {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Grade0),
            1 => Some(Self::Grade1),
            2 => Some(Self::Grade2),
            3 => Some(Self::Grade3),
            4 => Some(Self::Grade4),
            _ => None,
        }
    }

    #[must_use]
    pub const fn to_approval_grade(self) -> ApprovalGrade {
        match self {
            Self::Grade0 => ApprovalGrade::G0,
            Self::Grade1 => ApprovalGrade::G1,
            Self::Grade2 => ApprovalGrade::G2,
            Self::Grade3 | Self::Grade4 => ApprovalGrade::G3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostExclusivity {
    #[default]
    SessionExclusive,
    SharedHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttributionScope {
    PerAction,
    #[default]
    InstanceLevel,
}

impl AttributionScope {
    #[must_use]
    pub fn parse_yaml_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "per-action" => Some(Self::PerAction),
            "instance-level" => Some(Self::InstanceLevel),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerAction => "per-action",
            Self::InstanceLevel => "instance-level",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SharedHostBindingMode {
    SharedTerminalK4,
    #[default]
    StrictK5AndDirectChild,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAttributionPolicy {
    pub host_exclusivity: HostExclusivity,
    pub attribution_scope: AttributionScope,
    pub min_attribution_grade: EvidenceGrade,
    pub binding_mode: SharedHostBindingMode,
}

impl HostAttributionPolicy {
    #[must_use]
    pub const fn session_exclusive(min_attribution_grade: EvidenceGrade) -> Self {
        Self {
            host_exclusivity: HostExclusivity::SessionExclusive,
            attribution_scope: AttributionScope::PerAction,
            min_attribution_grade,
            binding_mode: SharedHostBindingMode::StrictK5AndDirectChild,
        }
    }

    #[must_use]
    pub const fn shared_host(
        attribution_scope: AttributionScope,
        min_attribution_grade: EvidenceGrade,
        binding_mode: SharedHostBindingMode,
    ) -> Self {
        Self {
            host_exclusivity: HostExclusivity::SharedHost,
            attribution_scope,
            min_attribution_grade,
            binding_mode,
        }
    }
}

impl Default for HostAttributionPolicy {
    fn default() -> Self {
        Self::shared_host(
            AttributionScope::InstanceLevel,
            EvidenceGrade::Grade2,
            SharedHostBindingMode::StrictK5AndDirectChild,
        )
    }
}
