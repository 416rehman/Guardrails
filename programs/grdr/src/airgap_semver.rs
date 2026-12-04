// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! SemVer 2.0.0 parsing and precedence comparison for air-gap bundles and security floors.

pub use grdr_update::BundleSemVer;

use crate::airgap::AirgapCliError;

pub fn parse_bundle_semver(raw: &str) -> Result<BundleSemVer, AirgapCliError> {
    grdr_update::parse_bundle_semver(raw).map_err(AirgapCliError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_prerelease_precedence_follows_semver_2_0_0() {
        let ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.2",
            "1.0.0-alpha.10",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0-rc.2",
            "1.0.0",
            "1.0.1-alpha.1",
        ];
        for pair in ordered.windows(2) {
            let left = parse_bundle_semver(pair[0]).unwrap();
            let right = parse_bundle_semver(pair[1]).unwrap();
            assert!(left < right, "expected {} < {}", pair[0], pair[1]);
        }
        assert!(parse_bundle_semver("1.0.0-").is_err());
        assert!(parse_bundle_semver("1.0.0-rc..1").is_err());
        assert!(parse_bundle_semver("1.0.0+").is_err());
        assert!(parse_bundle_semver("1.0.0+build+extra").is_err());
        assert!(parse_bundle_semver("01.0.0").is_err());
        assert!(parse_bundle_semver("1.0.0-rc.01").is_err());
    }
}
