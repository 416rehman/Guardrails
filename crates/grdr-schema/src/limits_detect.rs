// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[detect.tuning]`: bounds for scoped expiring suppressions and typed detection tunables.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const DETECT_TUNING_SECTION: &str = "detect.tuning";
pub(crate) const DETECT_TUNING_KEYS: &[&str] = &[
    "suppression_default_days",
    "suppression_max_days",
    "suppression_max_per_org",
    "suppression_justification_max_chars",
    "suppression_max_matched_records",
    "tunable_max_list_items",
    "tunable_max_duration_secs",
    "tunable_max_int_value",
    "tunable_max_overrides_per_org",
    "scope_token_max_chars",
    "identifier_max_chars",
    "tunable_item_max_chars",
    "tunable_name_max_chars",
    "tunable_description_max_chars",
];

const CEILING_SUPPRESSION_DAYS: u32 = 90;
const CEILING_RECORDS_PER_ORG: usize = 65_536;
const CEILING_JUSTIFICATION_CHARS: usize = 4_096;
const CEILING_LIST_ITEMS: usize = 1_024;
const CEILING_DURATION_SECS: u64 = 604_800;
const CEILING_INT_VALUE: u64 = 1_000_000;
const CEILING_TEXT_CHARS: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectLimits {
    pub tuning: DetectTuningLimits,
}

/// Bounds for detection suppressions and typed rule tunables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectTuningLimits {
    /// Default suppression expiry in days when a quick action creates one.
    pub suppression_default_days: u32,
    /// Hard maximum suppression expiry in days (cannot exceed 90).
    pub suppression_max_days: u32,
    /// Maximum stored suppressions per organisation.
    pub suppression_max_per_org: usize,
    /// Maximum justification length in characters.
    pub suppression_justification_max_chars: usize,
    /// Maximum suppressed match records kept in memory per organisation.
    pub suppression_max_matched_records: usize,
    /// Maximum entries allowed in a bounded list tunable.
    pub tunable_max_list_items: usize,
    /// Maximum duration in seconds allowed for a duration tunable.
    pub tunable_max_duration_secs: u64,
    /// Maximum positive integer value allowed for a count or threshold tunable.
    pub tunable_max_int_value: u64,
    /// Maximum stored tunable layer overrides per organisation.
    pub tunable_max_overrides_per_org: usize,
    /// Maximum length of one suppression scope value (a path, host, agent, group or device).
    pub scope_token_max_chars: usize,
    /// Maximum length of an organisation, rule, owner or approver identifier.
    pub identifier_max_chars: usize,
    /// Maximum length of one entry of a list tunable.
    pub tunable_item_max_chars: usize,
    /// Maximum length of a tunable name.
    pub tunable_name_max_chars: usize,
    /// Maximum length of a tunable description.
    pub tunable_description_max_chars: usize,
}

pub(crate) fn parse_detect(sections: &SectionMap<'_>) -> Result<DetectLimits, LimitsError> {
    let s = DETECT_TUNING_SECTION;
    Ok(DetectLimits {
        tuning: DetectTuningLimits {
            suppression_default_days: req_u32(sections, s, "suppression_default_days")?,
            suppression_max_days: req_u32(sections, s, "suppression_max_days")?,
            suppression_max_per_org: req_usize(sections, s, "suppression_max_per_org")?,
            suppression_justification_max_chars: req_usize(
                sections,
                s,
                "suppression_justification_max_chars",
            )?,
            suppression_max_matched_records: req_usize(
                sections,
                s,
                "suppression_max_matched_records",
            )?,
            tunable_max_list_items: req_usize(sections, s, "tunable_max_list_items")?,
            tunable_max_duration_secs: req_u64(sections, s, "tunable_max_duration_secs")?,
            tunable_max_int_value: req_u64(sections, s, "tunable_max_int_value")?,
            tunable_max_overrides_per_org: req_usize(sections, s, "tunable_max_overrides_per_org")?,
            scope_token_max_chars: req_usize(sections, s, "scope_token_max_chars")?,
            identifier_max_chars: req_usize(sections, s, "identifier_max_chars")?,
            tunable_item_max_chars: req_usize(sections, s, "tunable_item_max_chars")?,
            tunable_name_max_chars: req_usize(sections, s, "tunable_name_max_chars")?,
            tunable_description_max_chars: req_usize(sections, s, "tunable_description_max_chars")?,
        },
    })
}

pub(crate) fn validate_detect(d: &DetectLimits) -> Result<(), LimitsError> {
    let t = &d.tuning;
    if t.suppression_max_days == 0 || t.suppression_max_days > CEILING_SUPPRESSION_DAYS {
        return Err(bound(
            "detect.tuning.suppression_max_days",
            &format!("must be in 1..={CEILING_SUPPRESSION_DAYS}"),
        ));
    }
    if t.suppression_default_days == 0 || t.suppression_default_days > t.suppression_max_days {
        return Err(bound(
            "detect.tuning.suppression_default_days",
            "must be in 1..=suppression_max_days",
        ));
    }
    for (key, value) in [
        (
            "detect.tuning.suppression_max_per_org",
            t.suppression_max_per_org,
        ),
        (
            "detect.tuning.suppression_max_matched_records",
            t.suppression_max_matched_records,
        ),
        (
            "detect.tuning.tunable_max_overrides_per_org",
            t.tunable_max_overrides_per_org,
        ),
    ] {
        if !(1..=CEILING_RECORDS_PER_ORG).contains(&value) {
            return Err(bound(
                key,
                &format!("must be in 1..={CEILING_RECORDS_PER_ORG}"),
            ));
        }
    }
    if !(1..=CEILING_JUSTIFICATION_CHARS).contains(&t.suppression_justification_max_chars) {
        return Err(bound(
            "detect.tuning.suppression_justification_max_chars",
            &format!("must be in 1..={CEILING_JUSTIFICATION_CHARS}"),
        ));
    }
    for (key, value) in [
        (
            "detect.tuning.scope_token_max_chars",
            t.scope_token_max_chars,
        ),
        ("detect.tuning.identifier_max_chars", t.identifier_max_chars),
        (
            "detect.tuning.tunable_item_max_chars",
            t.tunable_item_max_chars,
        ),
        (
            "detect.tuning.tunable_name_max_chars",
            t.tunable_name_max_chars,
        ),
        (
            "detect.tuning.tunable_description_max_chars",
            t.tunable_description_max_chars,
        ),
    ] {
        if !(1..=CEILING_TEXT_CHARS).contains(&value) {
            return Err(bound(key, &format!("must be in 1..={CEILING_TEXT_CHARS}")));
        }
    }
    if !(1..=CEILING_LIST_ITEMS).contains(&t.tunable_max_list_items) {
        return Err(bound(
            "detect.tuning.tunable_max_list_items",
            &format!("must be in 1..={CEILING_LIST_ITEMS}"),
        ));
    }
    if !(1..=CEILING_DURATION_SECS).contains(&t.tunable_max_duration_secs) {
        return Err(bound(
            "detect.tuning.tunable_max_duration_secs",
            &format!("must be in 1..={CEILING_DURATION_SECS}"),
        ));
    }
    if !(1..=CEILING_INT_VALUE).contains(&t.tunable_max_int_value) {
        return Err(bound(
            "detect.tuning.tunable_max_int_value",
            &format!("must be in 1..={CEILING_INT_VALUE}"),
        ));
    }
    Ok(())
}

fn bound(key: &str, reason: &str) -> LimitsError {
    LimitsError::InvalidBound {
        key: key.to_owned(),
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use crate::limits::{LimitsConfig, load_embedded_limits, validate_limits};

    #[test]
    fn detect_tuning_limits_are_bounded_and_cross_checked() {
        let good = load_embedded_limits().expect("embedded limits");
        assert_eq!(good.detect.tuning.suppression_default_days, 30);
        assert_eq!(good.detect.tuning.suppression_max_days, 90);
        for mutate in [
            |l: &mut LimitsConfig| l.detect.tuning.suppression_max_days = 0,
            |l: &mut LimitsConfig| l.detect.tuning.suppression_max_days = 91,
            |l: &mut LimitsConfig| l.detect.tuning.suppression_default_days = 0,
            |l: &mut LimitsConfig| l.detect.tuning.suppression_default_days = 91,
            |l: &mut LimitsConfig| l.detect.tuning.suppression_max_per_org = 0,
            |l: &mut LimitsConfig| l.detect.tuning.suppression_justification_max_chars = 0,
            |l: &mut LimitsConfig| l.detect.tuning.suppression_max_matched_records = 0,
            |l: &mut LimitsConfig| l.detect.tuning.tunable_max_list_items = 0,
            |l: &mut LimitsConfig| l.detect.tuning.tunable_max_duration_secs = 0,
            |l: &mut LimitsConfig| l.detect.tuning.tunable_max_int_value = 0,
            |l: &mut LimitsConfig| l.detect.tuning.tunable_max_overrides_per_org = 0,
            |l: &mut LimitsConfig| l.detect.tuning.scope_token_max_chars = 0,
            |l: &mut LimitsConfig| l.detect.tuning.identifier_max_chars = 0,
            |l: &mut LimitsConfig| l.detect.tuning.tunable_item_max_chars = 0,
            |l: &mut LimitsConfig| l.detect.tuning.tunable_name_max_chars = 0,
            |l: &mut LimitsConfig| l.detect.tuning.tunable_description_max_chars = 0,
        ] {
            let mut bad = good.clone();
            mutate(&mut bad);
            assert!(validate_limits(&bad).is_err());
        }
    }
}
