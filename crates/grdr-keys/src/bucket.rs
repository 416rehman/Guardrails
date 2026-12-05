// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Per-process token bucket for root back end calls (`kms_calls_per_s`, `kms_burst`), so a
//! cold start or a wave of refreshes stays inside this process's share of the KMS quota.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use grdr_ports::KeyError;

pub(crate) struct TokenBucket {
    per_s: f64,
    burst: f64,
    state: Mutex<Level>,
}

struct Level {
    tokens: f64,
    at: Instant,
}

impl TokenBucket {
    pub(crate) fn new(per_s: u32, burst: u32) -> Self {
        let burst = f64::from(burst.max(1));
        Self {
            per_s: f64::from(per_s.max(1)),
            burst,
            state: Mutex::new(Level {
                tokens: burst,
                at: Instant::now(),
            }),
        }
    }

    /// Takes a token without waiting; background refreshes skip a pass when the bucket is dry.
    pub(crate) fn try_take(&self) -> bool {
        self.take_or_wait().is_none()
    }

    /// Takes a token, waiting up to `max_wait`; the caller is on a blocking thread.
    pub(crate) fn take(&self, max_wait: Duration) -> Result<(), KeyError> {
        let started = Instant::now();
        loop {
            let Some(wait) = self.take_or_wait() else {
                return Ok(());
            };
            if started.elapsed().saturating_add(wait) > max_wait {
                return Err(KeyError::unavailable(
                    "This server's Keys back end call budget is exhausted.",
                    "Retry shortly, or raise server.keys.kms_calls_per_s within the KMS quota.",
                ));
            }
            std::thread::sleep(wait);
        }
    }

    /// `None` when a token was taken, otherwise how long until one is available.
    fn take_or_wait(&self) -> Option<Duration> {
        let Ok(mut level) = self.state.lock() else {
            return Some(Duration::from_secs(1));
        };
        let now = Instant::now();
        let refill = now.saturating_duration_since(level.at).as_secs_f64() * self.per_s;
        level.tokens = (level.tokens + refill).min(self.burst);
        level.at = now;
        if level.tokens >= 1.0 {
            level.tokens -= 1.0;
            return None;
        }
        Some(Duration::from_secs_f64((1.0 - level.tokens) / self.per_s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spends_the_burst_then_refuses_without_waiting() {
        let bucket = TokenBucket::new(1, 3);
        assert!(bucket.try_take());
        assert!(bucket.try_take());
        assert!(bucket.try_take());
        assert!(!bucket.try_take());
        assert!(bucket.take(Duration::from_millis(10)).is_err());
    }

    #[test]
    fn refills_at_the_configured_rate() {
        let bucket = TokenBucket::new(1_000, 1);
        assert!(bucket.try_take());
        assert!(bucket.take(Duration::from_millis(500)).is_ok());
    }
}
