// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[filter]` limits: bounds of every AIP-160 filter the server and the local console parse
//! (GRDR-LIMITS-0001).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32};
use crate::limits_types::LimitsError;

pub(crate) const FILTER_SECTION: &str = "filter";
pub(crate) const FILTER_KEYS: &[&str] = &["max_chars", "max_depth", "max_terms"];

/// Bounds of one AIP-160 filter, checked before and while it is parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterLimits {
    /// Longest filter, in characters.
    pub max_chars: u32,
    /// Deepest nesting of parentheses and `NOT` a filter may use.
    pub max_depth: u32,
    /// Most comparisons one filter may hold.
    pub max_terms: u32,
}

pub(crate) fn parse_filter_limits(sections: &SectionMap<'_>) -> Result<FilterLimits, LimitsError> {
    let s = FILTER_SECTION;
    Ok(FilterLimits {
        max_chars: req_u32(sections, s, "max_chars")?,
        max_depth: req_u32(sections, s, "max_depth")?,
        max_terms: req_u32(sections, s, "max_terms")?,
    })
}

fn bound(key: &str, value: u32, min: u32, max: u32) -> Result<(), LimitsError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(LimitsError::InvalidBound {
            key: format!("{FILTER_SECTION}.{key}"),
            reason: format!("must be in {min}..={max}"),
        })
    }
}

/// The depth bound stays far below what a worker thread's stack can recurse through.
pub(crate) fn validate_filter_limits(f: &FilterLimits) -> Result<(), LimitsError> {
    bound("max_chars", f.max_chars, 64, 16_384)?;
    bound("max_depth", f.max_depth, 2, 64)?;
    bound("max_terms", f.max_terms, 1, 256)?;
    Ok(())
}
