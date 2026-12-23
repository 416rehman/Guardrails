// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.metrics]` and `[server.watchdog]` limits: typed loading and bound validation
//! (GRDR-LIMITS-0001).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const METRICS_SECTION: &str = "server.metrics";
pub(crate) const METRICS_KEYS: &[&str] = &[
    "latency_bucket_first_ms",
    "latency_bucket_factor",
    "latency_bucket_count",
    "max_request_classes",
    "otlp_export_interval_s",
];

pub(crate) const WATCHDOG_SECTION: &str = "server.watchdog";
pub(crate) const WATCHDOG_KEYS: &[&str] =
    &["probe_interval_s", "probe_timeout_ms", "alarm_after_s"];

/// How the server's own metrics are bucketed, classed and pushed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerMetricsLimits {
    /// Upper bound of the first latency bucket, in milliseconds.
    pub latency_bucket_first_ms: u32,
    /// Each later latency bucket's upper bound is the previous one times this.
    pub latency_bucket_factor: u32,
    /// Number of finite latency buckets; one more catches everything above them.
    pub latency_bucket_count: u32,
    /// Most request classes the request-class table may declare.
    pub max_request_classes: usize,
    /// Seconds between pushes of the metrics to the OTLP endpoint, when one is set.
    pub otlp_export_interval_s: u64,
}

/// The synthetic sensor's schedule and the deadline of its alarm (`docs/design/20` O-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerWatchdogLimits {
    /// Seconds between runs of the probes.
    pub probe_interval_s: u64,
    /// Milliseconds one probe may take before it counts as a failure.
    pub probe_timeout_ms: u64,
    /// Seconds a path may go without a passing probe before its alarm is raised.
    pub alarm_after_s: u64,
}

pub(crate) fn parse_metrics(sections: &SectionMap<'_>) -> Result<ServerMetricsLimits, LimitsError> {
    let s = METRICS_SECTION;
    Ok(ServerMetricsLimits {
        latency_bucket_first_ms: req_u32(sections, s, "latency_bucket_first_ms")?,
        latency_bucket_factor: req_u32(sections, s, "latency_bucket_factor")?,
        latency_bucket_count: req_u32(sections, s, "latency_bucket_count")?,
        max_request_classes: req_usize(sections, s, "max_request_classes")?,
        otlp_export_interval_s: req_u64(sections, s, "otlp_export_interval_s")?,
    })
}

pub(crate) fn parse_watchdog(
    sections: &SectionMap<'_>,
) -> Result<ServerWatchdogLimits, LimitsError> {
    let s = WATCHDOG_SECTION;
    Ok(ServerWatchdogLimits {
        probe_interval_s: req_u64(sections, s, "probe_interval_s")?,
        probe_timeout_ms: req_u64(sections, s, "probe_timeout_ms")?,
        alarm_after_s: req_u64(sections, s, "alarm_after_s")?,
    })
}

fn check(section: &str, key: &str, value: u64, min: u64, max: u64) -> Result<(), LimitsError> {
    if (min..=max).contains(&value) {
        return Ok(());
    }
    Err(LimitsError::InvalidBound {
        key: format!("{section}.{key}"),
        reason: format!("must be in {min}..={max}"),
    })
}

pub(crate) fn validate_observability(
    metrics: &ServerMetricsLimits,
    watchdog: &ServerWatchdogLimits,
) -> Result<(), LimitsError> {
    validate_metrics(metrics)?;
    validate_watchdog(watchdog)
}

fn validate_metrics(metrics: &ServerMetricsLimits) -> Result<(), LimitsError> {
    let s = METRICS_SECTION;
    check(
        s,
        "latency_bucket_first_ms",
        u64::from(metrics.latency_bucket_first_ms),
        1,
        1_000,
    )?;
    check(
        s,
        "latency_bucket_factor",
        u64::from(metrics.latency_bucket_factor),
        2,
        10,
    )?;
    check(
        s,
        "latency_bucket_count",
        u64::from(metrics.latency_bucket_count),
        4,
        24,
    )?;
    check(
        s,
        "max_request_classes",
        u64::try_from(metrics.max_request_classes).unwrap_or(u64::MAX),
        4,
        64,
    )?;
    check(
        s,
        "otlp_export_interval_s",
        metrics.otlp_export_interval_s,
        10,
        3_600,
    )?;
    let top_ms = (0..metrics.latency_bucket_count)
        .try_fold(u64::from(metrics.latency_bucket_first_ms), |bound, _| {
            bound.checked_mul(u64::from(metrics.latency_bucket_factor))
        });
    if top_ms.is_none_or(|top| top > 3_600_000) {
        return Err(LimitsError::InvalidBound {
            key: format!("{s}.latency_bucket_count"),
            reason: "the largest latency bucket must not exceed one hour".to_owned(),
        });
    }
    Ok(())
}

fn validate_watchdog(watchdog: &ServerWatchdogLimits) -> Result<(), LimitsError> {
    let s = WATCHDOG_SECTION;
    check(s, "probe_interval_s", watchdog.probe_interval_s, 30, 300)?;
    check(
        s,
        "probe_timeout_ms",
        watchdog.probe_timeout_ms,
        100,
        60_000,
    )?;
    check(
        s,
        "alarm_after_s",
        watchdog.alarm_after_s,
        watchdog.probe_interval_s,
        600,
    )?;
    if watchdog.probe_timeout_ms >= watchdog.probe_interval_s.saturating_mul(1_000) {
        return Err(LimitsError::InvalidBound {
            key: format!("{s}.probe_timeout_ms"),
            reason: "must be shorter than probe_interval_s".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    fn metrics() -> ServerMetricsLimits {
        load_embedded_limits()
            .expect("embedded limits")
            .server
            .metrics
    }

    fn watchdog() -> ServerWatchdogLimits {
        load_embedded_limits()
            .expect("embedded limits")
            .server
            .watchdog
    }

    #[test]
    fn the_shipped_values_pass_their_own_bounds() {
        validate_metrics(&metrics()).expect("metrics");
        validate_watchdog(&watchdog()).expect("watchdog");
    }

    #[test]
    fn the_alarm_deadline_cannot_pass_ten_minutes() {
        let late = ServerWatchdogLimits {
            alarm_after_s: 601,
            ..watchdog()
        };
        assert!(validate_watchdog(&late).is_err());
    }

    #[test]
    fn the_alarm_cannot_fire_before_a_probe_has_run_twice_over() {
        let early = ServerWatchdogLimits {
            alarm_after_s: watchdog().probe_interval_s - 1,
            ..watchdog()
        };
        assert!(validate_watchdog(&early).is_err());
    }

    #[test]
    fn a_probe_timeout_must_fit_inside_the_interval() {
        let slow = ServerWatchdogLimits {
            probe_timeout_ms: watchdog().probe_interval_s * 1_000,
            ..watchdog()
        };
        assert!(validate_watchdog(&slow).is_err());
    }

    #[test]
    fn latency_buckets_cannot_overflow_or_pass_an_hour() {
        let huge = ServerMetricsLimits {
            latency_bucket_first_ms: 1_000,
            latency_bucket_factor: 10,
            latency_bucket_count: 24,
            ..metrics()
        };
        assert!(validate_metrics(&huge).is_err());
        let flat = ServerMetricsLimits {
            latency_bucket_factor: 1,
            ..metrics()
        };
        assert!(validate_metrics(&flat).is_err());
    }
}
