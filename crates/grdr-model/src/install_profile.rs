// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Wire names of [`InstallProfile`], shared by every flag and file that carries one (D-48).

use std::fmt;
use std::str::FromStr;

use crate::InstallProfile;

/// A profile name that is not one of [`InstallProfile::ALL`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown install profile '{0}' (expected user or protected)")]
pub struct UnknownInstallProfile(pub String);

impl InstallProfile {
    pub const ALL: [Self; 2] = [Self::User, Self::Protected];

    /// The name used on the command line and in serialized records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Protected => "protected",
        }
    }
}

impl fmt::Display for InstallProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InstallProfile {
    type Err = UnknownInstallProfile;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.as_str() == raw)
            .ok_or_else(|| UnknownInstallProfile(raw.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_match_serde_and_round_trip() {
        for profile in InstallProfile::ALL {
            let json = serde_json::to_string(&profile).unwrap();
            assert_eq!(json, format!("\"{}\"", profile.as_str()));
            assert_eq!(profile.as_str().parse::<InstallProfile>(), Ok(profile));
        }
        assert!("Protected".parse::<InstallProfile>().is_err());
        assert!("".parse::<InstallProfile>().is_err());
    }
}
