// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Shared endpoint update authority and attempt-report domain types (`D-22`, `D-48`).

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Update authority governing who installs Guardrails binary updates on this endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateAuthority {
    #[default]
    #[serde(rename = "self", alias = "self_managed")]
    SelfManaged,
    Managed,
    Image,
}

/// Outcome recorded for each endpoint update attempt (`applied`, `failed`, `rolled_back`, `refused`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateAttemptOutcome {
    Applied,
    Failed,
    RolledBack,
    Refused,
}

/// Domain record emitted for every endpoint update attempt and sent via `FleetService::ReportUpdate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReport {
    pub device_id: String,
    pub report_id: String,
    pub channel: String,
    pub outcome: UpdateAttemptOutcome,
    pub from_version: String,
    pub target_version: String,
    pub active_slot: String,
    pub authority: UpdateAuthority,
    pub reason_code: String,
    pub reason: String,
    pub reported_at: Timestamp,
}

/// Error returned when parsing an unknown update authority string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown update authority '{0}' (expected self, managed, or image)")]
pub struct UnknownUpdateAuthority(pub String);

/// Error returned when parsing an unknown update outcome string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown update outcome '{0}' (expected applied, failed, rolled_back, or refused)")]
pub struct UnknownUpdateOutcome(pub String);

impl UpdateAuthority {
    pub const ALL: [Self; 3] = [Self::SelfManaged, Self::Managed, Self::Image];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfManaged => "self",
            Self::Managed => "managed",
            Self::Image => "image",
        }
    }

    #[must_use]
    pub const fn allows_binary_self_update(self) -> bool {
        matches!(self, Self::SelfManaged)
    }

    #[must_use]
    pub const fn allows_content_pack_update(self) -> bool {
        matches!(self, Self::SelfManaged | Self::Image)
    }
}

impl fmt::Display for UpdateAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UpdateAuthority {
    type Err = UnknownUpdateAuthority;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim().to_ascii_lowercase();
        match trimmed.as_str() {
            "self" | "self_managed" => Ok(Self::SelfManaged),
            "managed" => Ok(Self::Managed),
            "image" => Ok(Self::Image),
            _ => Err(UnknownUpdateAuthority(raw.trim().to_owned())),
        }
    }
}

impl UpdateAttemptOutcome {
    pub const ALL: [Self; 4] = [Self::Applied, Self::Failed, Self::RolledBack, Self::Refused];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
            Self::Refused => "refused",
        }
    }
}

impl fmt::Display for UpdateAttemptOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UpdateAttemptOutcome {
    type Err = UnknownUpdateOutcome;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == trimmed)
            .ok_or_else(|| UnknownUpdateOutcome(raw.trim().to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_round_trip_and_capabilities() {
        for auth in UpdateAuthority::ALL {
            assert_eq!(auth.as_str().parse::<UpdateAuthority>(), Ok(auth));
            let json = serde_json::to_string(&auth).unwrap();
            assert_eq!(json, format!("\"{}\"", auth.as_str()));
        }
        assert!("self_managed".parse::<UpdateAuthority>() == Ok(UpdateAuthority::SelfManaged));
        assert!(UpdateAuthority::SelfManaged.allows_binary_self_update());
        assert!(UpdateAuthority::SelfManaged.allows_content_pack_update());
        assert!(!UpdateAuthority::Managed.allows_binary_self_update());
        assert!(!UpdateAuthority::Managed.allows_content_pack_update());
        assert!(!UpdateAuthority::Image.allows_binary_self_update());
        assert!(UpdateAuthority::Image.allows_content_pack_update());
    }

    #[test]
    fn outcome_round_trip() {
        for outcome in UpdateAttemptOutcome::ALL {
            assert_eq!(
                outcome.as_str().parse::<UpdateAttemptOutcome>(),
                Ok(outcome)
            );
        }
        assert!("invalid".parse::<UpdateAttemptOutcome>().is_err());
    }
}
