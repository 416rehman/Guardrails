// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Multi-segment Maven / dot-numeric version parser and comparator (`docs/design/14`).

use std::cmp::Ordering;

use crate::IntelError;
use crate::version_ecosystems::{
    check_version_bounds, cmp_numeric_segments, parse_leading_release,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum MavenQualifier {
    Alpha(u64),
    Beta(u64),
    Milestone(u64),
    Rc(u64),
    Snapshot,
    Release,
    Sp(u64),
    Other(String, u64),
}

impl Ord for MavenQualifier {
    fn cmp(&self, other: &Self) -> Ordering {
        let rank = |q: &Self| -> u8 {
            match q {
                Self::Alpha(_) => 0,
                Self::Beta(_) => 1,
                Self::Milestone(_) => 2,
                Self::Rc(_) => 3,
                Self::Snapshot => 4,
                Self::Release => 5,
                Self::Sp(_) => 6,
                Self::Other(_, _) => 7,
            }
        };
        rank(self)
            .cmp(&rank(other))
            .then_with(|| match (self, other) {
                (Self::Alpha(a), Self::Alpha(b))
                | (Self::Beta(a), Self::Beta(b))
                | (Self::Milestone(a), Self::Milestone(b))
                | (Self::Rc(a), Self::Rc(b))
                | (Self::Sp(a), Self::Sp(b)) => a.cmp(b),
                (Self::Other(sa, na), Self::Other(sb, nb)) => sa.cmp(sb).then_with(|| na.cmp(nb)),
                _ => Ordering::Equal,
            })
    }
}

impl PartialOrd for MavenQualifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Multi-segment Maven / dot-numeric version comparator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenVersion {
    segments: Vec<u64>,
    qualifier: MavenQualifier,
}

impl Ord for MavenVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_numeric_segments(&self.segments, &other.segments)
            .then_with(|| self.qualifier.cmp(&other.qualifier))
    }
}

impl PartialOrd for MavenVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl MavenVersion {
    pub fn parse(raw: &str) -> Result<Self, IntelError> {
        let trimmed = check_version_bounds(raw)?;
        let no_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let lower = no_v.split('+').next().unwrap_or(no_v).to_ascii_lowercase();
        let (segments, tail) = parse_leading_release(&lower)?;
        let clean_tail = tail.trim_start_matches(['.', '-', '_']);
        let qualifier = if clean_tail.is_empty() {
            MavenQualifier::Release
        } else {
            let (word, num) = split_alpha_and_number(clean_tail)?;
            match word {
                "a" | "alpha" => MavenQualifier::Alpha(num),
                "b" | "beta" => MavenQualifier::Beta(num),
                "m" | "milestone" => MavenQualifier::Milestone(num),
                "rc" | "cr" => MavenQualifier::Rc(num),
                "snapshot" => MavenQualifier::Snapshot,
                "ga" | "final" | "release" => MavenQualifier::Release,
                "sp" => MavenQualifier::Sp(num),
                other => MavenQualifier::Other(other.to_owned(), num),
            }
        };
        Ok(Self {
            segments,
            qualifier,
        })
    }
}

fn split_alpha_and_number(input: &str) -> Result<(&str, u64), IntelError> {
    let word_len = input.bytes().take_while(u8::is_ascii_alphabetic).count();
    let word = input.get(..word_len).unwrap_or("");
    let rest = input
        .get(word_len..)
        .unwrap_or("")
        .trim_start_matches(['.', '-', '_']);
    if rest.is_empty() {
        return Ok((word, 0));
    }
    let num = rest
        .parse::<u64>()
        .map_err(|_| IntelError::CodecParse("invalid qualifier number".into()))?;
    Ok((word, num))
}
