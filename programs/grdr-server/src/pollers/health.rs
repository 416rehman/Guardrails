// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_integrations::outbox::CircuitBreakerConfig;
use jiff::Timestamp;

/// Whether a source is being read normally or has been failing. An open circuit stops requests
/// until its cooldown ends; the first request after that is the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceHealth {
    Healthy { consecutive_failures: u32 },
    Open { retry_at: Timestamp },
}

/// When a source is next due and how healthy it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SourceSchedule {
    pub(crate) next_run_at: Timestamp,
    pub(crate) health: SourceHealth,
}

impl SourceSchedule {
    pub(crate) const fn due_now(now: Timestamp) -> Self {
        Self {
            next_run_at: now,
            health: SourceHealth::Healthy {
                consecutive_failures: 0,
            },
        }
    }

    pub(crate) fn is_due(&self, now: Timestamp) -> bool {
        self.next_run_at <= now
    }

    pub(crate) fn after_success(self, now: Timestamp, interval_secs: u64) -> Self {
        Self {
            next_run_at: after(now, interval_secs),
            health: SourceHealth::Healthy {
                consecutive_failures: 0,
            },
        }
    }

    pub(crate) fn after_failure(
        self,
        now: Timestamp,
        interval_secs: u64,
        breaker: CircuitBreakerConfig,
    ) -> Self {
        let failures = match self.health {
            SourceHealth::Healthy {
                consecutive_failures,
            } => consecutive_failures.saturating_add(1),
            SourceHealth::Open { .. } => breaker.failure_threshold,
        };
        if failures >= breaker.failure_threshold {
            let cooldown = u64::try_from(breaker.open_cooldown_secs).unwrap_or(0);
            let retry_at = after(now, cooldown);
            return Self {
                next_run_at: retry_at,
                health: SourceHealth::Open { retry_at },
            };
        }
        Self {
            next_run_at: after(now, interval_secs),
            health: SourceHealth::Healthy {
                consecutive_failures: failures,
            },
        }
    }

    pub(crate) const fn circuit_label(&self) -> &'static str {
        match self.health {
            SourceHealth::Healthy { .. } => "closed",
            SourceHealth::Open { .. } => "open",
        }
    }
}

fn after(now: Timestamp, secs: u64) -> Timestamp {
    let delta = i64::try_from(secs).unwrap_or(i64::MAX);
    Timestamp::from_second(now.as_second().saturating_add(delta)).unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BREAKER: CircuitBreakerConfig = CircuitBreakerConfig {
        failure_threshold: 2,
        open_cooldown_secs: 600,
        half_open_success_threshold: 1,
    };

    fn at(secs: i64) -> Timestamp {
        Timestamp::from_second(secs).expect("timestamp")
    }

    #[test]
    fn failures_open_the_circuit_and_a_success_closes_it() {
        let start = SourceSchedule::due_now(at(0));
        assert!(start.is_due(at(0)));
        let first = start.after_failure(at(0), 60, BREAKER);
        assert_eq!(first.next_run_at, at(60));
        assert_eq!(first.circuit_label(), "closed");
        let second = first.after_failure(at(60), 60, BREAKER);
        assert_eq!(second.next_run_at, at(660));
        assert_eq!(second.circuit_label(), "open");
        assert!(!second.is_due(at(100)));
        let probe_failed = second.after_failure(at(660), 60, BREAKER);
        assert_eq!(probe_failed.circuit_label(), "open");
        let recovered = probe_failed.after_success(at(1300), 60);
        assert_eq!(recovered.circuit_label(), "closed");
        assert_eq!(recovered.next_run_at, at(1360));
    }
}
