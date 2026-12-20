// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::LazyLock;
use std::time::Duration;

use grdr_crypto::fill_random;
use grdr_integrations::outbox::{CircuitBreakerConfig, OutboxLimits};
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_schema::limits::{
    RetryPolicy, ServerIntegrationsLimits, ServerOutboxLimits, load_embedded_limits,
};

const SECS_PER_DAY: i64 = 86_400;
const MS_PER_SECOND_INT: u64 = 1_000;

/// Outbox timing and retry numbers, read once from `contracts/limits.toml`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct OutboxTuning {
    pub(crate) retry: RetryPolicy,
    pub(crate) outbox: ServerOutboxLimits,
    pub(crate) integrations: ServerIntegrationsLimits,
}

static TUNING: LazyLock<Result<OutboxTuning, String>> = LazyLock::new(|| {
    load_embedded_limits()
        .map(|limits| OutboxTuning {
            retry: limits.retry.webhook_deliver,
            outbox: limits.server.outbox,
            integrations: limits.server.integrations,
        })
        .map_err(|e| e.to_string())
});

pub(crate) fn tuning() -> Result<&'static OutboxTuning, CodedError> {
    TUNING.as_ref().map_err(|detail| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("Embedded limits are unusable: {detail}"),
            "Rebuild with a valid contracts/limits.toml.",
        )
    })
}

impl OutboxTuning {
    pub(crate) fn queue_limits(&self) -> OutboxLimits {
        OutboxLimits {
            max_items: usize::try_from(self.outbox.queue_max_items).unwrap_or(usize::MAX),
            dedup_ttl_ms: seconds_to_ms(self.outbox.dedup_retention_secs),
            max_cursors: usize::try_from(self.outbox.queue_max_cursors).unwrap_or(usize::MAX),
        }
    }

    pub(crate) fn breaker(&self) -> CircuitBreakerConfig {
        CircuitBreakerConfig {
            failure_threshold: self.outbox.breaker_failure_threshold,
            open_cooldown_secs: i64::try_from(self.outbox.breaker_open_cooldown_secs)
                .unwrap_or(i64::MAX),
            half_open_success_threshold: self.outbox.breaker_half_open_success_threshold,
        }
    }

    /// Delay before retry number `attempts`, growing by the policy multiplier and spread by its
    /// jitter, never above the policy's `max_backoff_ms`. `jitter_unit` is a number in
    /// `0.0..=1.0`.
    pub(crate) fn backoff_ms(&self, attempts: u32, jitter_unit: f64) -> u64 {
        let ceiling = Duration::from_millis(self.retry.max_backoff_ms);
        let initial = Duration::from_millis(self.retry.initial_backoff_ms).as_secs_f64();
        let exponent = i32::try_from(attempts.saturating_sub(1)).unwrap_or(i32::MAX);
        let grown = (initial * self.retry.multiplier.powi(exponent)).min(ceiling.as_secs_f64());
        let spread = 1.0 + self.retry.jitter * (2.0 * jitter_unit.clamp(0.0, 1.0) - 1.0);
        let delay = Duration::try_from_secs_f64(grown * spread)
            .unwrap_or(ceiling)
            .min(ceiling);
        u64::try_from(delay.as_millis()).unwrap_or(self.retry.max_backoff_ms)
    }

    pub(crate) fn dead_letter_retention_secs(&self) -> i64 {
        i64::from(self.outbox.dead_letter_retention_days).saturating_mul(SECS_PER_DAY)
    }

    pub(crate) fn worker_interval(&self) -> Duration {
        Duration::from_millis(self.outbox.worker_interval_ms)
    }

    pub(crate) fn worker_interval_ms_i64(&self) -> i64 {
        i64::try_from(self.outbox.worker_interval_ms).unwrap_or(i64::MAX)
    }

    pub(crate) fn claim_lease_ms(&self) -> i64 {
        i64::try_from(self.outbox.claim_lease_ms).unwrap_or(i64::MAX)
    }

    /// How long an open circuit stays open before a probe is allowed.
    pub(crate) fn open_cooldown_ms(&self) -> i64 {
        seconds_to_ms(self.outbox.breaker_open_cooldown_secs)
    }

    /// Delay before the next try: the longer of the backoff and the destination's `Retry-After`
    /// hint, held between the policy's `initial_backoff_ms` and `max_backoff_ms`.
    pub(crate) fn retry_delay_ms(
        &self,
        attempts: u32,
        retry_after_secs: Option<u64>,
        jitter_unit: f64,
    ) -> i64 {
        let hinted_ms = retry_after_secs
            .unwrap_or(0)
            .saturating_mul(MS_PER_SECOND_INT);
        self.clamp_delay_ms(hinted_ms.max(self.backoff_ms(attempts, jitter_unit)))
    }

    fn clamp_delay_ms(&self, delay_ms: u64) -> i64 {
        let bounded = delay_ms.clamp(self.retry.initial_backoff_ms, self.retry.max_backoff_ms);
        i64::try_from(bounded).unwrap_or(i64::MAX)
    }
}

/// Converts a configured interval in seconds, saturating instead of overflowing.
pub(crate) fn seconds_to_ms(secs: u64) -> i64 {
    i64::try_from(secs.saturating_mul(MS_PER_SECOND_INT)).unwrap_or(i64::MAX)
}

pub(crate) fn jitter_unit() -> f64 {
    let mut bytes = [0_u8; 4];
    if fill_random(&mut bytes).is_err() {
        return 0.5;
    }
    f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_follows_the_limits_policy_with_bounded_jitter() {
        let t = tuning().expect("tuning");
        assert_eq!(t.retry.max_attempts, 6);
        let first = t.backoff_ms(1, 0.5);
        assert_eq!(first, t.retry.initial_backoff_ms);
        let third_low = t.backoff_ms(3, 0.0);
        let third_high = t.backoff_ms(3, 1.0);
        assert!(third_low < third_high);
        let nominal = t.retry.initial_backoff_ms * 9;
        assert!(third_low <= nominal && nominal <= third_high);
        assert!(t.clamp_delay_ms(u64::MAX) <= i64::try_from(t.retry.max_backoff_ms).expect("fits"));
        assert!(t.clamp_delay_ms(0) >= i64::try_from(t.retry.initial_backoff_ms).expect("fits"));
    }

    #[test]
    fn retry_after_sets_the_delay_inside_the_policy_bounds() {
        let t = tuning().expect("tuning");
        let max = i64::try_from(t.retry.max_backoff_ms).expect("fits");
        let hinted = t.retry_delay_ms(1, Some(2), 0.0);
        assert!(hinted >= 2_000, "waited {hinted} ms");
        assert!(hinted <= max);
        assert_eq!(t.retry_delay_ms(1, Some(u64::MAX), 0.5), max);
        assert_eq!(
            t.retry_delay_ms(2, None, 0.5),
            i64::try_from(t.backoff_ms(2, 0.5)).expect("fits")
        );
        assert!(
            t.retry_delay_ms(1, Some(0), 0.5)
                >= i64::try_from(t.retry.initial_backoff_ms).expect("fits")
        );
    }

    #[test]
    fn breaker_and_rechecks_come_from_limits() {
        let t = tuning().expect("tuning");
        assert_eq!(
            t.breaker().failure_threshold,
            t.outbox.breaker_failure_threshold
        );
        assert!(t.outbox.max_destinations_file_bytes > 0);
        assert_eq!(t.dead_letter_retention_secs(), 30 * 86_400);
        assert_eq!(t.open_cooldown_ms(), 60_000);
        assert_eq!(seconds_to_ms(u64::MAX), i64::MAX);
        assert!(t.claim_lease_ms() >= t.worker_interval_ms_i64());
        assert!(t.outbox.secret_recheck_secs > 0 && t.outbox.quiet_hours_recheck_secs > 0);
    }
}
