// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[activity]` limits: Activity reads on the server and in the local console (GRDR-LIMITS-0001).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64};
use crate::limits_types::LimitsError;

pub(crate) const ACTIVITY_SECTION: &str = "activity";
pub(crate) const ACTIVITY_KEYS: &[&str] = &[
    "page_size_default",
    "page_size_max",
    "interactive_scan_rows",
    "background_threshold_rows",
    "sample_rate_max",
    "small_group_min",
    "top_k_default",
    "top_k_max",
    "group_by_max",
    "auto_buckets_max",
    "tail_min_interval_ms",
    "suggest_limit_default",
    "suggest_limit_max",
    "session_markers_max",
    "sparkline_points",
    "concurrent_reads_per_org",
    "default_range_secs",
    "retention_secs",
    "saved_views_per_owner",
    "saved_view_text_max_chars",
    "target_template_depth_cap",
    "target_template_arg_cap",
    "local_page_size",
    "local_max_page",
    "local_write_skew_secs",
    "local_reader_busy_timeout_ms",
];

/// Bounds of Activity reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityLimits {
    /// Events per page when a request names no page size.
    pub page_size_default: u32,
    /// Largest page a request may ask for.
    pub page_size_max: u32,
    /// Raw events an interactive read may scan before Allow events are sampled.
    pub interactive_scan_rows: u64,
    /// Estimated events above which a read is refused and offered as a background hunt.
    pub background_threshold_rows: u64,
    /// Largest sampling rate (one Allow event in N).
    pub sample_rate_max: u32,
    /// Groups smaller than this on a person-linked field render as "fewer than N".
    pub small_group_min: u32,
    /// Values or groups returned when a request names no top K.
    pub top_k_default: u32,
    /// Largest top K a request may ask for.
    pub top_k_max: u32,
    /// Most group-by fields one aggregate may name.
    pub group_by_max: u32,
    /// Most time buckets one aggregate may return.
    pub auto_buckets_max: u32,
    /// Shortest interval between two tail polls of one Lens.
    pub tail_min_interval_ms: u32,
    /// Suggestions returned when a request names no limit.
    pub suggest_limit_default: u32,
    /// Largest suggestion limit.
    pub suggest_limit_max: u32,
    /// Most markers one session summary carries.
    pub session_markers_max: u32,
    /// Points in a pattern sparkline.
    pub sparkline_points: u32,
    /// Activity reads one organisation may run at once.
    pub concurrent_reads_per_org: u32,
    /// Range read when a Lens names no window, in seconds.
    pub default_range_secs: u64,
    /// Longest range a Lens may cover, in seconds.
    pub retention_secs: u64,
    /// Saved views one person may own.
    pub saved_views_per_owner: u32,
    /// Longest saved view name, route or search string, in characters.
    pub saved_view_text_max_chars: u32,
    /// Maximum path or URL segment depth retained in `target_template`.
    pub target_template_depth_cap: u32,
    /// Maximum argument count retained in command `target_template`.
    pub target_template_arg_cap: u32,
    /// Page size for local flight recorder Activity scans.
    pub local_page_size: u32,
    /// Maximum allowed page size for local flight recorder queries.
    pub local_max_page: u32,
    /// Second skew margin applied to local flight recorder index range queries.
    pub local_write_skew_secs: u64,
    /// SQLite busy timeout for read-only local flight recorder connections, in milliseconds.
    pub local_reader_busy_timeout_ms: u64,
}

pub(crate) fn parse_activity(sections: &SectionMap<'_>) -> Result<ActivityLimits, LimitsError> {
    let s = ACTIVITY_SECTION;
    Ok(ActivityLimits {
        page_size_default: req_u32(sections, s, "page_size_default")?,
        page_size_max: req_u32(sections, s, "page_size_max")?,
        interactive_scan_rows: req_u64(sections, s, "interactive_scan_rows")?,
        background_threshold_rows: req_u64(sections, s, "background_threshold_rows")?,
        sample_rate_max: req_u32(sections, s, "sample_rate_max")?,
        small_group_min: req_u32(sections, s, "small_group_min")?,
        top_k_default: req_u32(sections, s, "top_k_default")?,
        top_k_max: req_u32(sections, s, "top_k_max")?,
        group_by_max: req_u32(sections, s, "group_by_max")?,
        auto_buckets_max: req_u32(sections, s, "auto_buckets_max")?,
        tail_min_interval_ms: req_u32(sections, s, "tail_min_interval_ms")?,
        suggest_limit_default: req_u32(sections, s, "suggest_limit_default")?,
        suggest_limit_max: req_u32(sections, s, "suggest_limit_max")?,
        session_markers_max: req_u32(sections, s, "session_markers_max")?,
        sparkline_points: req_u32(sections, s, "sparkline_points")?,
        concurrent_reads_per_org: req_u32(sections, s, "concurrent_reads_per_org")?,
        default_range_secs: req_u64(sections, s, "default_range_secs")?,
        retention_secs: req_u64(sections, s, "retention_secs")?,
        saved_views_per_owner: req_u32(sections, s, "saved_views_per_owner")?,
        saved_view_text_max_chars: req_u32(sections, s, "saved_view_text_max_chars")?,
        target_template_depth_cap: req_u32(sections, s, "target_template_depth_cap")?,
        target_template_arg_cap: req_u32(sections, s, "target_template_arg_cap")?,
        local_page_size: req_u32(sections, s, "local_page_size")?,
        local_max_page: req_u32(sections, s, "local_max_page")?,
        local_write_skew_secs: req_u64(sections, s, "local_write_skew_secs")?,
        local_reader_busy_timeout_ms: req_u64(sections, s, "local_reader_busy_timeout_ms")?,
    })
}

fn bound(key: &str, value: u64, min: u64, max: u64) -> Result<(), LimitsError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(LimitsError::InvalidBound {
            key: format!("{ACTIVITY_SECTION}.{key}"),
            reason: format!("must be in {min}..={max}"),
        })
    }
}

pub(crate) fn validate_activity(a: &ActivityLimits) -> Result<(), LimitsError> {
    let n = u64::from;
    bound("page_size_max", n(a.page_size_max), 10, 5_000)?;
    bound(
        "page_size_default",
        n(a.page_size_default),
        1,
        n(a.page_size_max),
    )?;
    bound(
        "interactive_scan_rows",
        a.interactive_scan_rows,
        1_000,
        100_000_000,
    )?;
    bound(
        "background_threshold_rows",
        a.background_threshold_rows,
        a.interactive_scan_rows,
        10_000_000_000,
    )?;
    bound("sample_rate_max", n(a.sample_rate_max), 2, 100_000)?;
    bound("small_group_min", n(a.small_group_min), 2, 100)?;
    bound("top_k_max", n(a.top_k_max), 1, 1_000)?;
    bound("top_k_default", n(a.top_k_default), 1, n(a.top_k_max))?;
    bound("group_by_max", n(a.group_by_max), 1, 4)?;
    bound("auto_buckets_max", n(a.auto_buckets_max), 10, 2_000)?;
    bound(
        "tail_min_interval_ms",
        n(a.tail_min_interval_ms),
        250,
        60_000,
    )?;
    bound("suggest_limit_max", n(a.suggest_limit_max), 1, 200)?;
    bound(
        "suggest_limit_default",
        n(a.suggest_limit_default),
        1,
        n(a.suggest_limit_max),
    )?;
    bound("session_markers_max", n(a.session_markers_max), 1, 10_000)?;
    bound("sparkline_points", n(a.sparkline_points), 2, 200)?;
    bound(
        "concurrent_reads_per_org",
        n(a.concurrent_reads_per_org),
        1,
        256,
    )?;
    bound("retention_secs", a.retention_secs, 3_600, 63_072_000)?;
    bound(
        "default_range_secs",
        a.default_range_secs,
        60,
        a.retention_secs,
    )?;
    bound(
        "saved_views_per_owner",
        n(a.saved_views_per_owner),
        1,
        10_000,
    )?;
    bound(
        "saved_view_text_max_chars",
        n(a.saved_view_text_max_chars),
        16,
        16_384,
    )?;
    bound(
        "target_template_depth_cap",
        n(a.target_template_depth_cap),
        1,
        64,
    )?;
    bound(
        "target_template_arg_cap",
        n(a.target_template_arg_cap),
        1,
        64,
    )?;
    bound("local_max_page", n(a.local_max_page), 100, 100_000)?;
    bound(
        "local_page_size",
        n(a.local_page_size),
        1,
        n(a.local_max_page),
    )?;
    bound("local_write_skew_secs", a.local_write_skew_secs, 0, 60)?;
    bound(
        "local_reader_busy_timeout_ms",
        a.local_reader_busy_timeout_ms,
        100,
        60_000,
    )?;
    Ok(())
}
