// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use super::{CircuitBreakerConfig, CircuitState, OutboxQueue};
use crate::IntegrationError;

/// What the circuit breaker allows for one item the caller has already chosen to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Dispatch,
    Defer,
}

impl OutboxQueue {
    /// Asks the breaker whether `item_id` may be sent now. The caller picks the item (the job
    /// store decides the order); an open breaker whose cooldown has passed lets that item
    /// through as the single probe, and a half-open breaker with a probe in flight defers it.
    /// A probe that is admitted must end in `record_delivery` or `release_probe`.
    pub fn admit(&mut self, item_id: &str, now: Timestamp) -> Result<Admission, IntegrationError> {
        let Some(item) = self.items.get(item_id) else {
            return Err(IntegrationError::OutboxState(format!(
                "item {item_id} is not queued"
            )));
        };
        if self.items.values().any(|other| {
            other.envelope.stream == item.envelope.stream
                && other.envelope.record_id == item.envelope.record_id
                && (other.envelope.revision, other.sequence)
                    < (item.envelope.revision, item.sequence)
        }) {
            return Ok(Admission::Defer);
        }
        self.circuit.admit(now)
    }

    pub fn release_probe(&mut self) {
        self.circuit.release_probe();
    }
}

impl CircuitState {
    pub fn admit(&mut self, now: Timestamp) -> Result<Admission, IntegrationError> {
        match *self {
            CircuitState::Closed { .. } => Ok(Admission::Dispatch),
            CircuitState::Open { retry_after_at, .. } => {
                if now < retry_after_at {
                    return Err(IntegrationError::CircuitOpen {
                        retry_after_at: retry_after_at.to_string(),
                    });
                }
                *self = CircuitState::HalfOpen {
                    probes_in_flight: 1,
                    probes_succeeded: 0,
                };
                Ok(Admission::Dispatch)
            }
            CircuitState::HalfOpen {
                probes_in_flight,
                probes_succeeded,
            } => {
                if probes_in_flight > 0 {
                    return Ok(Admission::Defer);
                }
                *self = CircuitState::HalfOpen {
                    probes_in_flight: 1,
                    probes_succeeded,
                };
                Ok(Admission::Dispatch)
            }
        }
    }

    pub fn record_success(&mut self, config: CircuitBreakerConfig) {
        *self = match *self {
            CircuitState::Closed { .. } => CircuitState::Closed {
                consecutive_failures: 0,
            },
            CircuitState::HalfOpen {
                probes_succeeded, ..
            } => {
                let total = probes_succeeded.saturating_add(1);
                if total >= config.half_open_success_threshold {
                    CircuitState::Closed {
                        consecutive_failures: 0,
                    }
                } else {
                    CircuitState::HalfOpen {
                        probes_in_flight: 0,
                        probes_succeeded: total,
                    }
                }
            }
            CircuitState::Open { .. } => CircuitState::Closed {
                consecutive_failures: 0,
            },
        };
    }

    pub fn release_probe(&mut self) {
        if let CircuitState::HalfOpen {
            probes_in_flight,
            probes_succeeded,
        } = *self
        {
            *self = CircuitState::HalfOpen {
                probes_in_flight: probes_in_flight.saturating_sub(1),
                probes_succeeded,
            };
        }
    }

    pub fn record_failure(&mut self, now: Timestamp, config: CircuitBreakerConfig) {
        let cooldown = config.open_cooldown_secs;
        let retry_after =
            Timestamp::from_second(now.as_second().saturating_add(cooldown)).unwrap_or(now);

        *self = match *self {
            CircuitState::Closed {
                consecutive_failures,
            } => {
                let next_failures = consecutive_failures.saturating_add(1);
                if next_failures >= config.failure_threshold {
                    CircuitState::Open {
                        opened_at: now,
                        retry_after_at: retry_after,
                        consecutive_failures: next_failures,
                    }
                } else {
                    CircuitState::Closed {
                        consecutive_failures: next_failures,
                    }
                }
            }
            CircuitState::HalfOpen { .. } => CircuitState::Open {
                opened_at: now,
                retry_after_at: retry_after,
                consecutive_failures: config.failure_threshold,
            },
            CircuitState::Open {
                consecutive_failures,
                ..
            } => CircuitState::Open {
                opened_at: now,
                retry_after_at: retry_after,
                consecutive_failures: consecutive_failures.saturating_add(1),
            },
        };
    }
}
