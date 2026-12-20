// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[release_tuf]`: lifetimes and size budgets of the project TUF metadata a release publishes.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64};
use crate::limits_types::LimitsError;
use crate::limits_validate::{ensure_le, ensure_positive_u64};

pub(crate) const RELEASE_TUF_SECTION: &str = "release_tuf";

pub(crate) const RELEASE_TUF_KEYS: &[&str] = &[
    "binaries_expires_days",
    "targets_expires_days",
    "snapshot_expires_days",
    "timestamp_expires_days",
    "timestamp_max_bytes",
    "snapshot_max_bytes",
    "targets_max_bytes",
    "binaries_max_bytes",
    "origin_confirm_timeout_s",
    "origin_confirm_poll_s",
];

/// Expiries, file size budgets and origin wait times that `grdr release tuf` enforces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseTufLimits {
    pub binaries_expires_days: u32,
    pub targets_expires_days: u32,
    pub snapshot_expires_days: u32,
    pub timestamp_expires_days: u32,
    pub timestamp_max_bytes: u64,
    pub snapshot_max_bytes: u64,
    pub targets_max_bytes: u64,
    pub binaries_max_bytes: u64,
    pub origin_confirm_timeout_s: u64,
    pub origin_confirm_poll_s: u64,
}

pub(crate) fn parse_release_tuf(
    sections: &SectionMap<'_>,
) -> Result<ReleaseTufLimits, LimitsError> {
    let s = RELEASE_TUF_SECTION;
    Ok(ReleaseTufLimits {
        binaries_expires_days: req_u32(sections, s, "binaries_expires_days")?,
        targets_expires_days: req_u32(sections, s, "targets_expires_days")?,
        snapshot_expires_days: req_u32(sections, s, "snapshot_expires_days")?,
        timestamp_expires_days: req_u32(sections, s, "timestamp_expires_days")?,
        timestamp_max_bytes: req_u64(sections, s, "timestamp_max_bytes")?,
        snapshot_max_bytes: req_u64(sections, s, "snapshot_max_bytes")?,
        targets_max_bytes: req_u64(sections, s, "targets_max_bytes")?,
        binaries_max_bytes: req_u64(sections, s, "binaries_max_bytes")?,
        origin_confirm_timeout_s: req_u64(sections, s, "origin_confirm_timeout_s")?,
        origin_confirm_poll_s: req_u64(sections, s, "origin_confirm_poll_s")?,
    })
}

pub(crate) fn validate_release_tuf(l: &ReleaseTufLimits) -> Result<(), LimitsError> {
    for (key, value) in [
        ("binaries_expires_days", l.binaries_expires_days),
        ("targets_expires_days", l.targets_expires_days),
        ("snapshot_expires_days", l.snapshot_expires_days),
        ("timestamp_expires_days", l.timestamp_expires_days),
    ] {
        ensure_positive_u64(&format!("{RELEASE_TUF_SECTION}.{key}"), u64::from(value))?;
    }
    for (key, value) in [
        ("timestamp_max_bytes", l.timestamp_max_bytes),
        ("snapshot_max_bytes", l.snapshot_max_bytes),
        ("targets_max_bytes", l.targets_max_bytes),
        ("binaries_max_bytes", l.binaries_max_bytes),
        ("origin_confirm_timeout_s", l.origin_confirm_timeout_s),
        ("origin_confirm_poll_s", l.origin_confirm_poll_s),
    ] {
        ensure_positive_u64(&format!("{RELEASE_TUF_SECTION}.{key}"), value)?;
    }
    ensure_le(
        "release_tuf.origin_confirm_poll_s <= origin_confirm_timeout_s",
        l.origin_confirm_poll_s,
        l.origin_confirm_timeout_s,
    )?;
    ensure_le(
        "release_tuf.timestamp_expires_days <= snapshot_expires_days",
        u64::from(l.timestamp_expires_days),
        u64::from(l.snapshot_expires_days),
    )?;
    ensure_le(
        "release_tuf.snapshot_expires_days <= binaries_expires_days",
        u64::from(l.snapshot_expires_days),
        u64::from(l.binaries_expires_days),
    )?;
    ensure_le(
        "release_tuf.binaries_expires_days <= targets_expires_days",
        u64::from(l.binaries_expires_days),
        u64::from(l.targets_expires_days),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::limits::{
        EMBEDDED_LIMITS_TOML, LimitsConfig, load_embedded_limits, parse_limits_toml,
        validate_limits,
    };

    #[test]
    fn release_tuf_limits_follow_the_design_table() {
        let good = load_embedded_limits().unwrap().release_tuf;
        assert_eq!(good.binaries_expires_days, 90);
        assert_eq!(good.snapshot_expires_days, 7);
        assert_eq!(good.timestamp_expires_days, 1);
        assert_eq!(good.timestamp_max_bytes, 2 * 1024);
        assert_eq!(good.snapshot_max_bytes, 16 * 1024);
        assert_eq!(good.binaries_max_bytes, 256 * 1024);
    }

    #[test]
    fn release_tuf_limits_reject_a_missing_key_a_zero_and_a_timestamp_outliving_its_snapshot() {
        let missing = EMBEDDED_LIMITS_TOML.replace("binaries_max_bytes =", "# removed =");
        assert!(parse_limits_toml(&missing).is_err());

        let good: LimitsConfig = load_embedded_limits().unwrap();
        let mut zero = good.clone();
        zero.release_tuf.timestamp_max_bytes = 0;
        assert!(validate_limits(&zero).is_err());

        let mut inverted = good.clone();
        inverted.release_tuf.timestamp_expires_days =
            inverted.release_tuf.snapshot_expires_days + 1;
        assert!(validate_limits(&inverted).is_err());

        let mut snap_gt_bin = good.clone();
        snap_gt_bin.release_tuf.snapshot_expires_days =
            snap_gt_bin.release_tuf.binaries_expires_days + 1;
        assert!(validate_limits(&snap_gt_bin).is_err());

        let mut bin_gt_tgt = good;
        bin_gt_tgt.release_tuf.binaries_expires_days =
            bin_gt_tgt.release_tuf.targets_expires_days + 1;
        assert!(validate_limits(&bin_gt_tgt).is_err());
    }
}
