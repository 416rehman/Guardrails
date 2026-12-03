// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! SemVer 2.0.0 parsing and precedence comparison for air-gap bundles and security floors.

use std::cmp::Ordering;

use crate::airgap::AirgapCliError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrereleaseIdent {
    Numeric(u64),
    AlphaNum(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleSemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PrereleaseIdent>,
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BundleSemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for BundleSemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl BundleSemVer {
    #[must_use]
    pub fn encode_u64(&self) -> u64 {
        self.major
            .saturating_mul(1_000_000)
            .saturating_add(self.minor.saturating_mul(1_000))
            .saturating_add(self.patch)
    }
}

pub fn parse_bundle_semver(raw: &str) -> Result<BundleSemVer, AirgapCliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        return Err(AirgapCliError::InvalidInput(format!(
            "unsafe or malformed bundle version `{raw}`"
        )));
    }
    let no_build = match trimmed.split_once('+') {
        Some((before, build)) => {
            if build.contains('+') || build.split('.').any(str::is_empty) {
                return Err(AirgapCliError::InvalidInput(format!(
                    "malformed build metadata in `{raw}`"
                )));
            }
            before
        }
        None => trimmed,
    };
    let (core, prerelease) = match no_build.split_once('-') {
        Some((c, pre)) => (c, parse_prerelease(pre, raw)?),
        None => (no_build, Vec::new()),
    };
    let mut parts = core.split('.');
    let major = parse_ver_part(parts.next(), raw)?;
    let minor = parse_ver_part(parts.next(), raw)?;
    let patch = parse_ver_part(parts.next(), raw)?;
    if parts.next().is_some() {
        return Err(AirgapCliError::InvalidInput(format!(
            "invalid semver triple `{raw}`"
        )));
    }
    Ok(BundleSemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn parse_prerelease(pre: &str, full: &str) -> Result<Vec<PrereleaseIdent>, AirgapCliError> {
    if pre.is_empty() {
        return Err(AirgapCliError::InvalidInput(format!(
            "empty prerelease tag in `{full}`"
        )));
    }
    let mut out = Vec::new();
    for seg in pre.split('.') {
        if seg.is_empty() {
            return Err(AirgapCliError::InvalidInput(format!(
                "empty prerelease identifier in `{full}`"
            )));
        }
        if seg.bytes().all(|b| b.is_ascii_digit()) {
            if has_leading_zero(seg) {
                return Err(AirgapCliError::InvalidInput(format!(
                    "leading zero in prerelease identifier in `{full}`"
                )));
            }
            let num = seg.parse::<u64>().map_err(|_| {
                AirgapCliError::InvalidInput(format!("prerelease numeric overflow in `{full}`"))
            })?;
            out.push(PrereleaseIdent::Numeric(num));
        } else {
            out.push(PrereleaseIdent::AlphaNum(seg.to_owned()));
        }
    }
    Ok(out)
}

fn parse_ver_part(part: Option<&str>, full: &str) -> Result<u64, AirgapCliError> {
    let seg =
        part.ok_or_else(|| AirgapCliError::InvalidInput(format!("invalid semver `{full}`")))?;
    if seg.is_empty() || has_leading_zero(seg) || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AirgapCliError::InvalidInput(format!(
            "invalid numeric semver component in `{full}`"
        )));
    }
    seg.parse::<u64>()
        .map_err(|_| AirgapCliError::InvalidInput(format!("semver overflow in `{full}`")))
}

fn has_leading_zero(value: &str) -> bool {
    value.len() > 1 && value.starts_with('0')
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
