// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Ecosystem-aware package version parsers and comparators (`docs/design/14`).

use std::cmp::Ordering;

use crate::IntelError;
use crate::semver::{BoundOp, SemVerTuple, is_unbounded_all_versions_range};
pub use crate::version_maven::MavenVersion;

const MAX_RANGE_ALTERNATIVES: usize = 1_024;
const MAX_CLAUSES_PER_ALT: usize = 32;
const MAX_VERSION_STR_BYTES: usize = 512;
const MAX_RANGE_BYTES: usize = 4_096;
const MAX_RELEASE_SEGMENTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackageEcosystem {
    Semver,
    Pep440,
    Npm,
    Cargo,
    Maven,
    Go,
}

impl PackageEcosystem {
    #[must_use]
    pub fn from_purl(purl: &str) -> Self {
        let lower = purl.trim().to_ascii_lowercase();
        let rest = lower.strip_prefix("pkg:").unwrap_or(&lower);
        let eco = rest.split('/').next().unwrap_or("");
        match eco {
            "pypi" | "pip" | "python" => Self::Pep440,
            "npm" => Self::Npm,
            "cargo" | "crates.io" | "rust" => Self::Cargo,
            "maven" => Self::Maven,
            "golang" | "go" => Self::Go,
            _ => Self::Semver,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440PreKind {
    Alpha,
    Beta,
    Rc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pep440Phase {
    DevOnly(u64),
    Pre {
        kind: Pep440PreKind,
        num: u64,
        post: Option<u64>,
        dev: Option<u64>,
    },
    Final,
    Post {
        num: u64,
        dev: Option<u64>,
    },
}

impl Ord for Pep440Phase {
    fn cmp(&self, other: &Self) -> Ordering {
        let rank = |p: &Self| -> u8 {
            match p {
                Self::DevOnly(_) => 0,
                Self::Pre { .. } => 1,
                Self::Final => 2,
                Self::Post { .. } => 3,
            }
        };
        rank(self)
            .cmp(&rank(other))
            .then_with(|| match (self, other) {
                (Self::DevOnly(a), Self::DevOnly(b)) => a.cmp(b),
                (
                    Self::Pre {
                        kind: ka,
                        num: na,
                        post: pa,
                        dev: da,
                    },
                    Self::Pre {
                        kind: kb,
                        num: nb,
                        post: pb,
                        dev: db,
                    },
                ) => ka
                    .cmp(kb)
                    .then_with(|| na.cmp(nb))
                    .then_with(|| cmp_opt_post(*pa, *pb))
                    .then_with(|| cmp_opt_dev(*da, *db)),
                (Self::Post { num: na, dev: da }, Self::Post { num: nb, dev: db }) => {
                    na.cmp(nb).then_with(|| cmp_opt_dev(*da, *db))
                }
                _ => Ordering::Equal,
            })
    }
}

impl PartialOrd for Pep440Phase {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn cmp_opt_post(a: Option<u64>, b: Option<u64>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(x), Some(y)) => x.cmp(&y),
    }
}

fn cmp_opt_dev(a: Option<u64>, b: Option<u64>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(x), Some(y)) => x.cmp(&y),
    }
}

/// Public PEP 440 version identifier (local `+...` suffix ignored for ordering).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pep440Version {
    epoch: u64,
    release: Vec<u64>,
    phase: Pep440Phase,
}

impl Ord for Pep440Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| cmp_numeric_segments(&self.release, &other.release))
            .then_with(|| self.phase.cmp(&other.phase))
    }
}

impl PartialOrd for Pep440Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Pep440Version {
    pub fn parse(raw: &str) -> Result<Self, IntelError> {
        let trimmed = check_version_bounds(raw)?;
        let no_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let public = no_v.split('+').next().unwrap_or(no_v);
        let (epoch, after_epoch) = match public.split_once('!') {
            Some((ep, rest)) => {
                if ep.is_empty() || !ep.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(IntelError::CodecParse("invalid PEP 440 epoch".into()));
                }
                let val = ep
                    .parse::<u64>()
                    .map_err(|_| IntelError::CodecParse("PEP 440 epoch overflow".into()))?;
                (val, rest)
            }
            None => (0, public),
        };
        let lower = after_epoch.to_ascii_lowercase();
        let (release, tail) = parse_leading_release(&lower)?;
        let phase = parse_pep440_tail(tail)?;
        Ok(Self {
            epoch,
            release,
            phase,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedVersion {
    Semver(SemVerTuple),
    Pep440(Pep440Version),
    Maven(MavenVersion),
}

impl ParsedVersion {
    fn parse(raw: &str, eco: PackageEcosystem) -> Result<Self, IntelError> {
        match eco {
            PackageEcosystem::Pep440 => Pep440Version::parse(raw).map(Self::Pep440),
            PackageEcosystem::Maven => MavenVersion::parse(raw).map(Self::Maven),
            PackageEcosystem::Semver
            | PackageEcosystem::Npm
            | PackageEcosystem::Cargo
            | PackageEcosystem::Go => SemVerTuple::parse(raw).map(Self::Semver),
        }
    }

    fn cmp_same(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Self::Semver(a), Self::Semver(b)) => Some(a.cmp(b)),
            (Self::Pep440(a), Self::Pep440(b)) => Some(a.cmp(b)),
            (Self::Maven(a), Self::Maven(b)) => Some(a.cmp(b)),
            _ => None,
        }
    }
}

/// Checks whether a candidate string is a well-formed version token eligible to match
/// an unbounded `introduced: "0"` range without a fix bound.
#[must_use]
pub fn is_valid_unbounded_version_candidate(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || raw.len() > MAX_VERSION_STR_BYTES
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    SemVerTuple::parse(trimmed).is_ok()
        || Pep440Version::parse(trimmed).is_ok()
        || MavenVersion::parse(trimmed).is_ok()
}

/// Evaluates whether `candidate_version` matches `range_expr` under `ecosystem` rules.
/// Unbounded `introduced: "0"` alternatives match any syntactically valid version candidate.
#[must_use]
pub fn version_in_vulnerable_range_for_ecosystem(
    candidate_version: &str,
    range_expr: &str,
    ecosystem: PackageEcosystem,
) -> bool {
    let trimmed_cand = candidate_version.trim();
    if candidate_version.len() > MAX_VERSION_STR_BYTES
        || candidate_version.chars().any(char::is_control)
        || trimmed_cand.is_empty()
        || range_expr.len() > MAX_RANGE_BYTES
        || range_expr.chars().any(char::is_control)
    {
        return false;
    }
    if is_unbounded_all_versions_range(range_expr)
        && is_valid_unbounded_version_candidate(trimmed_cand)
    {
        return true;
    }
    let Ok(cand) = ParsedVersion::parse(trimmed_cand, ecosystem) else {
        return false;
    };
    for alt in range_expr.split("||").take(MAX_RANGE_ALTERNATIVES) {
        let trimmed = alt.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(clauses) = parse_ecosystem_clauses(trimmed, ecosystem) else {
            continue;
        };
        if clauses.is_empty() {
            continue;
        }
        let all_match = clauses.iter().all(|(op, bound)| {
            let Some(ord) = cand.cmp_same(bound) else {
                return false;
            };
            match op {
                BoundOp::Lt => ord == Ordering::Less,
                BoundOp::Le => ord != Ordering::Greater,
                BoundOp::Gt => ord == Ordering::Greater,
                BoundOp::Ge => ord != Ordering::Less,
                BoundOp::Eq => ord == Ordering::Equal,
            }
        });
        if all_match {
            return true;
        }
    }
    false
}

fn parse_ecosystem_clauses(
    expr: &str,
    eco: PackageEcosystem,
) -> Result<Vec<(BoundOp, ParsedVersion)>, IntelError> {
    let mut clauses = Vec::new();
    for raw_part in expr.split(',') {
        if clauses.len() >= MAX_CLAUSES_PER_ALT {
            return Err(IntelError::CodecParse(
                "version alternative exceeds clause count bound".into(),
            ));
        }
        let part = raw_part.trim();
        if part.is_empty()
            || part.starts_with("!=")
            || part.starts_with("~=")
            || part.starts_with('^')
        {
            return Err(IntelError::CodecParse("unsupported version clause".into()));
        }
        let (op, rest) = if let Some(r) = part.strip_prefix(">=") {
            (BoundOp::Ge, r)
        } else if let Some(r) = part.strip_prefix("<=") {
            (BoundOp::Le, r)
        } else if let Some(r) = part.strip_prefix("==") {
            (BoundOp::Eq, r)
        } else if let Some(r) = part.strip_prefix('>') {
            (BoundOp::Gt, r)
        } else if let Some(r) = part.strip_prefix('<') {
            (BoundOp::Lt, r)
        } else if let Some(r) = part.strip_prefix('=') {
            (BoundOp::Eq, r)
        } else {
            (BoundOp::Eq, part)
        };
        clauses.push((op, ParsedVersion::parse(rest.trim(), eco)?));
    }
    Ok(clauses)
}

pub(crate) fn check_version_bounds(raw: &str) -> Result<&str, IntelError> {
    if raw.len() > MAX_VERSION_STR_BYTES || raw.chars().any(char::is_control) {
        return Err(IntelError::CodecParse(
            "version string contains controls or exceeds bound".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(IntelError::CodecParse("empty or spaced version".into()));
    }
    Ok(trimmed)
}

pub(crate) fn cmp_numeric_segments(a: &[u64], b: &[u64]) -> Ordering {
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let va = a.get(i).copied().unwrap_or(0);
        let vb = b.get(i).copied().unwrap_or(0);
        let ord = va.cmp(&vb);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

pub(crate) fn parse_leading_release(input: &str) -> Result<(Vec<u64>, &str), IntelError> {
    let mut segments = Vec::new();
    let mut rest = input;
    loop {
        let digit_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            if segments.is_empty() {
                return Err(IntelError::CodecParse(
                    "version missing numeric release segment".into(),
                ));
            }
            break;
        }
        if segments.len() >= MAX_RELEASE_SEGMENTS {
            return Err(IntelError::CodecParse(
                "version exceeds maximum release segments".into(),
            ));
        }
        let num_str = rest.get(..digit_len).unwrap_or("");
        let num = num_str
            .parse::<u64>()
            .map_err(|_| IntelError::CodecParse("version release number overflow".into()))?;
        segments.push(num);
        rest = rest.get(digit_len..).unwrap_or("");
        if let Some(after_dot) = rest.strip_prefix('.')
            && after_dot.bytes().next().is_some_and(|b| b.is_ascii_digit())
        {
            rest = after_dot;
            continue;
        }
        break;
    }
    Ok((segments, rest))
}

fn parse_pep440_tail(tail: &str) -> Result<Pep440Phase, IntelError> {
    if tail.is_empty() {
        return Ok(Pep440Phase::Final);
    }
    let mut rest = tail;
    let mut pre: Option<(Pep440PreKind, u64)> = None;
    let mut post: Option<u64> = None;
    let mut dev: Option<u64> = None;

    if let Some((word, num, rem)) = consume_tag_and_number(rest) {
        match word {
            "a" | "alpha" => {
                pre = Some((Pep440PreKind::Alpha, num));
                rest = rem;
            }
            "b" | "beta" => {
                pre = Some((Pep440PreKind::Beta, num));
                rest = rem;
            }
            "c" | "rc" | "pre" | "preview" => {
                pre = Some((Pep440PreKind::Rc, num));
                rest = rem;
            }
            "post" | "rev" | "r" => {
                post = Some(num);
                rest = rem;
            }
            "dev" => {
                dev = Some(num);
                rest = rem;
            }
            _ => {
                return Err(IntelError::CodecParse(
                    "unsupported PEP 440 suffix tag".into(),
                ));
            }
        }
    } else {
        return Err(IntelError::CodecParse("invalid PEP 440 suffix".into()));
    }

    while !rest.is_empty() {
        let Some((word, num, rem)) = consume_tag_and_number(rest) else {
            return Err(IntelError::CodecParse("invalid PEP 440 suffix".into()));
        };
        match word {
            "post" | "rev" | "r" if pre.is_some() && post.is_none() && dev.is_none() => {
                post = Some(num);
            }
            "dev" if dev.is_none() => {
                dev = Some(num);
            }
            _ => {
                return Err(IntelError::CodecParse(
                    "out-of-order or duplicate PEP 440 suffix".into(),
                ));
            }
        }
        rest = rem;
    }

    if let Some((kind, num)) = pre {
        Ok(Pep440Phase::Pre {
            kind,
            num,
            post,
            dev,
        })
    } else if let Some(num) = post {
        Ok(Pep440Phase::Post { num, dev })
    } else if let Some(num) = dev {
        Ok(Pep440Phase::DevOnly(num))
    } else {
        Ok(Pep440Phase::Final)
    }
}

fn consume_tag_and_number(input: &str) -> Option<(&str, u64, &str)> {
    let trimmed = input.trim_start_matches(['.', '-', '_']);
    if trimmed.is_empty() {
        return None;
    }
    let word_len = trimmed.bytes().take_while(u8::is_ascii_alphabetic).count();
    if word_len == 0 {
        return None;
    }
    let word = trimmed.get(..word_len)?;
    let after_word = trimmed.get(word_len..)?.trim_start_matches(['.', '-', '_']);
    let digit_len = after_word.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return Some((word, 0, after_word));
    }
    let num = after_word.get(..digit_len)?.parse::<u64>().ok()?;
    let rem = after_word.get(digit_len..)?;
    Some((word, num, rem))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pep440_ordering_handles_epochs_dev_pre_post_and_local() {
        let ordered = [
            "1.0.0.dev0",
            "1.0.0a1.dev0",
            "1.0.0a1",
            "1.0.0a1.post1",
            "1.0.0b2",
            "1.0.0rc1",
            "1.0.0",
            "1.0.0.post1",
            "1.0.0.post2",
            "1.0.0.1",
            "1!2.0.0",
        ];
        for pair in ordered.windows(2) {
            let a = Pep440Version::parse(pair[0]).expect("parse a");
            let b = Pep440Version::parse(pair[1]).expect("parse b");
            assert!(a < b, "expected {} < {}", pair[0], pair[1]);
        }
        let with_local = Pep440Version::parse("1.0.0+local.1").unwrap();
        let plain = Pep440Version::parse("1.0").unwrap();
        assert_eq!(with_local.cmp(&plain), Ordering::Equal);
    }

    #[test]
    fn maven_four_part_and_qualifier_ordering() {
        let a = MavenVersion::parse("1.0.0-alpha.1").unwrap();
        let b = MavenVersion::parse("1.0.0-RC1").unwrap();
        let c = MavenVersion::parse("1.0.0").unwrap();
        let d = MavenVersion::parse("1.0.0.1").unwrap();
        let e = MavenVersion::parse("1.0.0-SP1").unwrap();
        assert!(a < b);
        assert!(b < c);
        assert!(c < d);
        assert!(c < e);
        assert!(version_in_vulnerable_range_for_ecosystem(
            "1.0.0.post1",
            ">=1.0.0, <1.0.1",
            PackageEcosystem::Pep440
        ));
        assert!(!version_in_vulnerable_range_for_ecosystem(
            "1.0.0.dev0",
            ">=1.0.0, <1.0.1",
            PackageEcosystem::Pep440
        ));
        assert!(version_in_vulnerable_range_for_ecosystem(
            "1!2.0.0",
            ">=1!1.0.0, <2!0.0.0",
            PackageEcosystem::Pep440
        ));
    }
}
