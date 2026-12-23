// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::limits_types::{LimitsError, RetryLimits, ServerIntegrationsLimits, ServerOutboxLimits};
use crate::limits_validate::{bound_err, ensure_le, ensure_positive_u64};

const MAX_RECHECK_SECS: u64 = 3_600;

/// Backoff policies of the delivery and reconnect retries.
pub(crate) fn validate_retry(r: &RetryLimits) -> Result<(), LimitsError> {
    for (name, pol) in [
        ("retry.uplink_reconnect", &r.uplink_reconnect),
        ("retry.ingest_flush", &r.ingest_flush),
        ("retry.kms_unwrap", &r.kms_unwrap),
        ("retry.webhook_deliver", &r.webhook_deliver),
    ] {
        ensure_positive_u64(name, u64::from(pol.max_attempts))?;
        ensure_positive_u64(name, pol.initial_backoff_ms)?;
        ensure_le(name, pol.initial_backoff_ms, pol.max_backoff_ms)?;
        if !(pol.multiplier.is_finite() && pol.multiplier >= 1.0) {
            return Err(bound_err(name, "multiplier must be >= 1.0"));
        }
        if !(pol.jitter.is_finite() && pol.jitter >= 0.0 && pol.jitter <= 1.0) {
            return Err(bound_err(name, "jitter must be in [0.0, 1.0]"));
        }
    }
    Ok(())
}

pub(crate) fn validate_outbox(o: &ServerOutboxLimits) -> Result<(), LimitsError> {
    for (key, value, min, max) in [
        (
            "server.outbox.max_destinations_file_bytes",
            o.max_destinations_file_bytes,
            1,
            4_194_304,
        ),
        (
            "server.outbox.secret_recheck_secs",
            o.secret_recheck_secs,
            1,
            MAX_RECHECK_SECS,
        ),
        (
            "server.outbox.quiet_hours_recheck_secs",
            o.quiet_hours_recheck_secs,
            1,
            MAX_RECHECK_SECS,
        ),
        (
            "server.outbox.breaker_failure_threshold",
            u64::from(o.breaker_failure_threshold),
            1,
            100,
        ),
        (
            "server.outbox.breaker_open_cooldown_secs",
            o.breaker_open_cooldown_secs,
            1,
            86_400,
        ),
        (
            "server.outbox.breaker_half_open_success_threshold",
            u64::from(o.breaker_half_open_success_threshold),
            1,
            100,
        ),
        (
            "server.outbox.dead_letter_retention_days",
            u64::from(o.dead_letter_retention_days),
            1,
            3_650,
        ),
        (
            "server.outbox.dedup_retention_secs",
            o.dedup_retention_secs,
            60,
            2_592_000,
        ),
        (
            "server.outbox.splunk_ack_timeout_secs",
            o.splunk_ack_timeout_secs,
            2,
            3_600,
        ),
        (
            "server.outbox.splunk_ack_poll_interval_ms",
            o.splunk_ack_poll_interval_ms,
            100,
            60_000,
        ),
        (
            "server.outbox.worker_interval_ms",
            o.worker_interval_ms,
            100,
            60_000,
        ),
        (
            "server.outbox.claim_lease_ms",
            o.claim_lease_ms,
            1_000,
            600_000,
        ),
        (
            "server.outbox.store_busy_timeout_ms",
            o.store_busy_timeout_ms,
            100,
            60_000,
        ),
        (
            "server.outbox.queue_max_items",
            u64::from(o.queue_max_items),
            1,
            1_000_000,
        ),
        (
            "server.outbox.queue_max_cursors",
            u64::from(o.queue_max_cursors),
            1,
            1_000_000,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(bound(key, &format!("must be in {min}..={max}")));
        }
    }
    if o.splunk_ack_poll_interval_ms >= o.splunk_ack_timeout_secs.saturating_mul(1_000) {
        return Err(bound(
            "server.outbox.splunk_ack_poll_interval_ms",
            "must be shorter than splunk_ack_timeout_secs",
        ));
    }
    if o.claim_lease_ms < o.worker_interval_ms {
        return Err(bound(
            "server.outbox.claim_lease_ms",
            "must not be shorter than worker_interval_ms",
        ));
    }
    if o.breaker_half_open_success_threshold > o.breaker_failure_threshold {
        return Err(bound(
            "server.outbox.breaker_half_open_success_threshold",
            "must not exceed breaker_failure_threshold",
        ));
    }
    Ok(())
}

pub(crate) fn validate_integrations(g: &ServerIntegrationsLimits) -> Result<(), LimitsError> {
    for (key, value, min, max) in [
        (
            "server.integrations.feed_batch_max_events",
            u64::from(g.feed_batch_max_events),
            1,
            10_000,
        ),
        (
            "server.integrations.feed_backlog_max_events",
            u64::from(g.feed_backlog_max_events),
            1,
            10_000_000,
        ),
        (
            "server.integrations.feed_retention_hours",
            u64::from(g.feed_retention_hours),
            1,
            8_760,
        ),
        (
            "server.integrations.feed_retained_max_events",
            u64::from(g.feed_retained_max_events),
            1,
            100_000_000,
        ),
        (
            "server.integrations.feed_read_page_default",
            u64::from(g.feed_read_page_default),
            1,
            10_000,
        ),
        (
            "server.integrations.feed_read_page_max",
            u64::from(g.feed_read_page_max),
            1,
            10_000,
        ),
        (
            "server.integrations.feed_follow_wait_max_ms",
            g.feed_follow_wait_max_ms,
            1_000,
            120_000,
        ),
        (
            "server.integrations.feed_follows_per_principal",
            u64::from(g.feed_follows_per_principal),
            1,
            1_000,
        ),
        (
            "server.integrations.feed_follows_per_organisation",
            u64::from(g.feed_follows_per_organisation),
            1,
            100_000,
        ),
        (
            "server.integrations.poller_tick_secs",
            g.poller_tick_secs,
            1,
            3_600,
        ),
        (
            "server.integrations.poller_max_pages",
            u64::from(g.poller_max_pages),
            1,
            1_000,
        ),
        (
            "server.integrations.poller_sources_file_max_bytes",
            g.poller_sources_file_max_bytes,
            1,
            4_194_304,
        ),
        (
            "server.integrations.poller_min_interval_secs",
            g.poller_min_interval_secs,
            1,
            86_400,
        ),
        (
            "server.integrations.poller_max_interval_secs",
            g.poller_max_interval_secs,
            1,
            2_592_000,
        ),
        (
            "server.integrations.poller_rate_per_minute",
            u64::from(g.poller_rate_per_minute),
            1,
            100_000,
        ),
        (
            "server.integrations.callout_max_timeout_ms",
            g.callout_max_timeout_ms,
            1,
            60_000,
        ),
        (
            "server.integrations.jwks_max_keys",
            u64::try_from(g.jwks_max_keys).unwrap_or(u64::MAX),
            1,
            1_024,
        ),
        (
            "server.integrations.deny_reason_max_chars",
            u64::try_from(g.deny_reason_max_chars).unwrap_or(u64::MAX),
            1,
            4_096,
        ),
        (
            "server.integrations.identifier_max_chars",
            u64::try_from(g.identifier_max_chars).unwrap_or(u64::MAX),
            1,
            256,
        ),
        (
            "server.integrations.callout_max_response_bytes",
            u64::try_from(g.callout_max_response_bytes).unwrap_or(u64::MAX),
            1,
            1_048_576,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(bound(key, &format!("must be in {min}..={max}")));
        }
    }
    if g.feed_batch_max_events > g.feed_backlog_max_events {
        return Err(bound(
            "server.integrations.feed_batch_max_events",
            "must not exceed feed_backlog_max_events",
        ));
    }
    if g.feed_backlog_max_events > g.feed_retained_max_events {
        return Err(bound(
            "server.integrations.feed_backlog_max_events",
            "must not exceed feed_retained_max_events",
        ));
    }
    if g.feed_read_page_default > g.feed_read_page_max {
        return Err(bound(
            "server.integrations.feed_read_page_default",
            "must not exceed feed_read_page_max",
        ));
    }
    if g.poller_min_interval_secs > g.poller_max_interval_secs {
        return Err(bound(
            "server.integrations.poller_min_interval_secs",
            "must not exceed poller_max_interval_secs",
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
    fn outbox_limits_are_bounded_and_cross_checked() {
        let good = load_embedded_limits().expect("embedded limits");
        for mutate in [
            |l: &mut LimitsConfig| l.server.outbox.secret_recheck_secs = 0,
            |l: &mut LimitsConfig| l.server.outbox.secret_recheck_secs = 86_400,
            |l: &mut LimitsConfig| l.server.outbox.quiet_hours_recheck_secs = 7_200,
            |l: &mut LimitsConfig| l.server.outbox.max_destinations_file_bytes = 0,
            |l: &mut LimitsConfig| l.server.outbox.max_destinations_file_bytes = 1 << 30,
            |l: &mut LimitsConfig| l.server.outbox.breaker_failure_threshold = 0,
            |l: &mut LimitsConfig| l.server.outbox.breaker_open_cooldown_secs = 0,
            |l: &mut LimitsConfig| l.server.outbox.dead_letter_retention_days = 0,
            |l: &mut LimitsConfig| l.server.outbox.worker_interval_ms = 1,
            |l: &mut LimitsConfig| l.server.outbox.claim_lease_ms = 1,
            |l: &mut LimitsConfig| {
                l.server.outbox.worker_interval_ms = 60_000;
                l.server.outbox.claim_lease_ms = 30_000;
            },
            |l: &mut LimitsConfig| l.server.outbox.store_busy_timeout_ms = 0,
            |l: &mut LimitsConfig| l.server.outbox.queue_max_items = 0,
            |l: &mut LimitsConfig| l.server.outbox.queue_max_cursors = 2_000_000,
            |l: &mut LimitsConfig| l.server.outbox.breaker_half_open_success_threshold = 99,
            |l: &mut LimitsConfig| l.server.integrations.feed_batch_max_events = 0,
            |l: &mut LimitsConfig| l.server.integrations.poller_tick_secs = 0,
            |l: &mut LimitsConfig| l.server.integrations.callout_max_timeout_ms = 120_000,
            |l: &mut LimitsConfig| {
                l.server.integrations.poller_min_interval_secs = 600;
                l.server.integrations.poller_max_interval_secs = 60;
            },
        ] {
            let mut bad = good.clone();
            mutate(&mut bad);
            assert!(validate_limits(&bad).is_err());
        }
    }
}
