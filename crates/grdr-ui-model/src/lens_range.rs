// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::lens_error::LensError;
use crate::lens_rules::LensRules;

const LIVE: &str = "live";
const PREVIOUS: &str = "prev";
const RANGE_SEPARATOR: &str = "..";
const MS_PER_SEC: i64 = 1_000;
/// Units a relative window is written in, largest first.
const UNITS: [(char, u64); 4] = [('d', 86_400), ('h', 3_600), ('m', 60), ('s', 1)];

/// The time range of a Lens: a window ending now, the live tail, or fixed UTC times.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Window {
    Live,
    Relative { seconds: u64 },
    Absolute { from_ms: i64, to_ms: i64 },
}

/// What a Lens is compared against: the window just before it, or a fixed baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Compare {
    Previous,
    Baseline { from_ms: i64, to_ms: i64 },
}

/// Seconds in `<n><unit>` such as `90m`, or `None` when it is not that shape.
pub(crate) fn relative_seconds(raw: &str) -> Option<u64> {
    let unit = raw.chars().next_back()?;
    let digits = raw.strip_suffix(unit)?;
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let per_unit = UNITS.iter().find(|(u, _)| *u == unit)?.1;
    digits.parse::<u64>().ok()?.checked_mul(per_unit)
}

fn absolute_range(raw: &str, rules: &LensRules) -> Option<(i64, i64)> {
    let (from, to) = raw.split_once(RANGE_SEPARATOR)?;
    let from_ms = Timestamp::from_str(from.trim()).ok()?.as_millisecond();
    let to_ms = Timestamp::from_str(to.trim()).ok()?.as_millisecond();
    let retention_ms = i64::try_from(rules.retention_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(MS_PER_SEC);
    (to_ms > from_ms && to_ms.saturating_sub(from_ms) <= retention_ms).then_some((from_ms, to_ms))
}

fn timestamp_text(ms: i64) -> Option<String> {
    Timestamp::from_millisecond(ms).ok().map(|t| t.to_string())
}

fn absolute_text(from_ms: i64, to_ms: i64) -> String {
    match (timestamp_text(from_ms), timestamp_text(to_ms)) {
        (Some(from), Some(to)) => format!("{from}{RANGE_SEPARATOR}{to}"),
        _ => String::new(),
    }
}

fn relative_text(seconds: u64, rules: &LensRules) -> String {
    if let Some(preset) = rules.presets.iter().find(|p| p.seconds == seconds) {
        return preset.label.clone();
    }
    let (unit, per_unit) = UNITS
        .iter()
        .find(|(_, per_unit)| seconds.is_multiple_of(*per_unit))
        .copied()
        .unwrap_or(('s', 1));
    format!("{}{unit}", seconds / per_unit)
}

impl Window {
    /// Reads `live`, `<n><unit>` or `<from>..<to>` against the operator's retention.
    pub fn parse(raw: &str, rules: &LensRules) -> Result<Self, LensError> {
        let raw = raw.trim();
        let bad = || LensError::value("range", raw);
        if raw == LIVE {
            return Ok(Self::Live);
        }
        if raw.contains(RANGE_SEPARATOR) {
            let (from_ms, to_ms) = absolute_range(raw, rules).ok_or_else(bad)?;
            return Ok(Self::Absolute { from_ms, to_ms });
        }
        let seconds = relative_seconds(raw)
            .filter(|s| (1..=rules.retention_secs).contains(s))
            .ok_or_else(bad)?;
        Ok(Self::Relative { seconds })
    }

    /// The one spelling of this window: a preset where one matches, otherwise the largest
    /// whole unit, and absolute times in UTC.
    #[must_use]
    pub fn param(&self, rules: &LensRules) -> String {
        match self {
            Self::Live => LIVE.to_owned(),
            Self::Relative { seconds } => relative_text(*seconds, rules),
            Self::Absolute { from_ms, to_ms } => absolute_text(*from_ms, *to_ms),
        }
    }
}

impl Compare {
    pub fn parse(raw: &str, rules: &LensRules) -> Result<Self, LensError> {
        let raw = raw.trim();
        if raw == PREVIOUS {
            return Ok(Self::Previous);
        }
        absolute_range(raw, rules)
            .map(|(from_ms, to_ms)| Self::Baseline { from_ms, to_ms })
            .ok_or_else(|| LensError::value("cmp", raw))
    }

    #[must_use]
    pub fn param(&self) -> String {
        match self {
            Self::Previous => PREVIOUS.to_owned(),
            Self::Baseline { from_ms, to_ms } => absolute_text(*from_ms, *to_ms),
        }
    }
}
