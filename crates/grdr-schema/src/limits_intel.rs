// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[intel]` limits: device breaker, sightings privacy floor, pack lane caps and the server mirror.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const INTEL_SECTION: &str = "intel";

/// The k-anonymity floor of the sightings design: a cohort below it never publishes.
const MIN_SIGHTINGS_COHORT_FLOOR: usize = 5;

pub(crate) const INTEL_KEYS: &[&str] = &[
    "breaker_hourly_blocks_max",
    "sightings_cohort_min",
    "sightings_org_tenure_days_min",
    "rapid_lane_records_max",
    "standard_lane_records_max",
    "mirror_tick_s",
    "mirror_interval_min_s",
    "mirror_interval_max_s",
    "mirror_fetch_timeout_s",
    "mirror_fetch_max_kb",
    "mirror_listing_prefix_kb",
    "mirror_requests_per_refresh_max",
    "mirror_pack_max_kb",
    "mirror_pack_validity_days",
    "mirror_feeds_file_max_kb",
    "mirror_feeds_max",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelLimits {
    /// New Block-mode matches on distinct artefacts one device may take in an hour before its
    /// intel entries are capped at Ask.
    pub breaker_hourly_blocks_max: usize,
    /// Distinct organisations that must report an artefact before a sighting is published.
    pub sightings_cohort_min: usize,
    /// Days an organisation must have been enrolled before its sightings count.
    pub sightings_org_tenure_days_min: u32,
    /// Records one rapid-lane intel pack may carry.
    pub rapid_lane_records_max: usize,
    /// Records one standard-lane intel pack may carry.
    pub standard_lane_records_max: usize,
    /// Seconds between checks for a feed that is due for a refresh.
    pub mirror_tick_s: u64,
    /// Shortest refresh interval a feed may declare, in seconds.
    pub mirror_interval_min_s: u64,
    /// Longest refresh interval a feed may declare, in seconds.
    pub mirror_interval_max_s: u64,
    /// Time one feed request may take, in seconds.
    pub mirror_fetch_timeout_s: u64,
    /// Largest response or imported file the mirror reads, in KiB.
    pub mirror_fetch_max_kb: usize,
    /// Bytes read from the start of a newest-first listing, in KiB.
    pub mirror_listing_prefix_kb: usize,
    /// Requests one refresh of one feed may make.
    pub mirror_requests_per_refresh_max: usize,
    /// Largest pack one feed publishes to devices, in KiB.
    pub mirror_pack_max_kb: u32,
    /// Days a published mirror pack stays valid after its refresh.
    pub mirror_pack_validity_days: u32,
    /// Largest operator or shipped feed list file, in KiB.
    pub mirror_feeds_file_max_kb: usize,
    /// Feeds one server may mirror.
    pub mirror_feeds_max: usize,
}

pub(crate) fn parse_intel(sections: &SectionMap<'_>) -> Result<IntelLimits, LimitsError> {
    let s = INTEL_SECTION;
    Ok(IntelLimits {
        breaker_hourly_blocks_max: req_usize(sections, s, "breaker_hourly_blocks_max")?,
        sightings_cohort_min: req_usize(sections, s, "sightings_cohort_min")?,
        sightings_org_tenure_days_min: req_u32(sections, s, "sightings_org_tenure_days_min")?,
        rapid_lane_records_max: req_usize(sections, s, "rapid_lane_records_max")?,
        standard_lane_records_max: req_usize(sections, s, "standard_lane_records_max")?,
        mirror_tick_s: req_u64(sections, s, "mirror_tick_s")?,
        mirror_interval_min_s: req_u64(sections, s, "mirror_interval_min_s")?,
        mirror_interval_max_s: req_u64(sections, s, "mirror_interval_max_s")?,
        mirror_fetch_timeout_s: req_u64(sections, s, "mirror_fetch_timeout_s")?,
        mirror_fetch_max_kb: req_usize(sections, s, "mirror_fetch_max_kb")?,
        mirror_listing_prefix_kb: req_usize(sections, s, "mirror_listing_prefix_kb")?,
        mirror_requests_per_refresh_max: req_usize(sections, s, "mirror_requests_per_refresh_max")?,
        mirror_pack_max_kb: req_u32(sections, s, "mirror_pack_max_kb")?,
        mirror_pack_validity_days: req_u32(sections, s, "mirror_pack_validity_days")?,
        mirror_feeds_file_max_kb: req_usize(sections, s, "mirror_feeds_file_max_kb")?,
        mirror_feeds_max: req_usize(sections, s, "mirror_feeds_max")?,
    })
}

pub(crate) fn validate_intel(l: &IntelLimits, org_intel_max_kb: u32) -> Result<(), LimitsError> {
    let to_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    let positive = [
        (
            "intel.breaker_hourly_blocks_max",
            to_u64(l.breaker_hourly_blocks_max),
        ),
        ("intel.sightings_cohort_min", to_u64(l.sightings_cohort_min)),
        (
            "intel.sightings_org_tenure_days_min",
            u64::from(l.sightings_org_tenure_days_min),
        ),
        (
            "intel.rapid_lane_records_max",
            to_u64(l.rapid_lane_records_max),
        ),
        (
            "intel.standard_lane_records_max",
            to_u64(l.standard_lane_records_max),
        ),
        ("intel.mirror_tick_s", l.mirror_tick_s),
        ("intel.mirror_interval_min_s", l.mirror_interval_min_s),
        ("intel.mirror_interval_max_s", l.mirror_interval_max_s),
        ("intel.mirror_fetch_timeout_s", l.mirror_fetch_timeout_s),
        ("intel.mirror_fetch_max_kb", to_u64(l.mirror_fetch_max_kb)),
        (
            "intel.mirror_listing_prefix_kb",
            to_u64(l.mirror_listing_prefix_kb),
        ),
        (
            "intel.mirror_requests_per_refresh_max",
            to_u64(l.mirror_requests_per_refresh_max),
        ),
        ("intel.mirror_pack_max_kb", u64::from(l.mirror_pack_max_kb)),
        (
            "intel.mirror_pack_validity_days",
            u64::from(l.mirror_pack_validity_days),
        ),
        (
            "intel.mirror_feeds_file_max_kb",
            to_u64(l.mirror_feeds_file_max_kb),
        ),
        ("intel.mirror_feeds_max", to_u64(l.mirror_feeds_max)),
    ];
    for (key, value) in positive {
        if value == 0 {
            return Err(LimitsError::InvalidBound {
                key: key.to_owned(),
                reason: "must be > 0".into(),
            });
        }
    }
    if l.sightings_cohort_min < MIN_SIGHTINGS_COHORT_FLOOR {
        return Err(LimitsError::InvalidBound {
            key: "intel.sightings_cohort_min".to_owned(),
            reason: format!("must be at least {MIN_SIGHTINGS_COHORT_FLOOR}"),
        });
    }
    if l.mirror_interval_min_s > l.mirror_interval_max_s {
        return Err(LimitsError::InvalidBound {
            key: "intel.mirror_interval_min_s".to_owned(),
            reason: "must not exceed intel.mirror_interval_max_s".into(),
        });
    }
    if l.mirror_pack_max_kb > org_intel_max_kb {
        return Err(LimitsError::InvalidBound {
            key: "intel.mirror_pack_max_kb".to_owned(),
            reason: "must not exceed packs.org_intel_max_kb".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::limits::{EMBEDDED_LIMITS_TOML, load_embedded_limits, parse_limits_toml};

    #[test]
    fn embedded_intel_limits_load() {
        let limits = load_embedded_limits().unwrap().intel;
        assert_eq!(limits.breaker_hourly_blocks_max, 3);
        assert_eq!(limits.sightings_cohort_min, 5);
        assert_eq!(limits.sightings_org_tenure_days_min, 30);
    }

    #[test]
    fn cohort_below_the_privacy_floor_is_rejected() {
        let src =
            EMBEDDED_LIMITS_TOML.replace("sightings_cohort_min = 5", "sightings_cohort_min = 4");
        let err = parse_limits_toml(&src).unwrap_err().to_string();
        assert!(err.contains("intel.sightings_cohort_min"), "{err}");
    }

    #[test]
    fn inverted_interval_bounds_are_rejected() {
        let src = EMBEDDED_LIMITS_TOML.replace(
            "mirror_interval_min_s = 900",
            "mirror_interval_min_s = 999999999",
        );
        let err = parse_limits_toml(&src).unwrap_err().to_string();
        assert!(err.contains("intel.mirror_interval_min_s"), "{err}");
    }

    #[test]
    fn mirror_pack_larger_than_the_organisation_cap_is_rejected() {
        let src =
            EMBEDDED_LIMITS_TOML.replace("mirror_pack_max_kb = 128", "mirror_pack_max_kb = 513");
        let err = parse_limits_toml(&src).unwrap_err().to_string();
        assert!(err.contains("intel.mirror_pack_max_kb"), "{err}");
    }
}
