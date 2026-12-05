// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded retry of root unwraps under `[retry.kms_unwrap]`; only transient failures retry.

use std::time::Duration;

use grdr_crypto::random_bytes_16;
use grdr_ports::{KeyError, KeyFailure};
use grdr_schema::limits::RetryPolicy;

pub(crate) fn with_retry<T>(
    policy: &RetryPolicy,
    mut op: impl FnMut() -> Result<T, KeyError>,
) -> Result<T, KeyError> {
    let mut attempt: u32 = 1;
    loop {
        match op() {
            Err(err) if err.failure == KeyFailure::Unavailable && attempt < policy.max_attempts => {
                std::thread::sleep(backoff(policy, attempt));
                attempt = attempt.saturating_add(1);
            }
            other => return other,
        }
    }
}

fn backoff(policy: &RetryPolicy, attempt: u32) -> Duration {
    let exp = i32::try_from(attempt.saturating_sub(1)).unwrap_or(i32::MAX);
    let base = (policy.initial_backoff_ms as f64) * policy.multiplier.powi(exp);
    let capped = base.min(policy.max_backoff_ms as f64);
    let spread = capped * policy.jitter * (unit_random() * 2.0 - 1.0);
    let ms = (capped + spread).max(0.0);
    Duration::from_millis(if ms.is_finite() {
        ms as u64
    } else {
        policy.max_backoff_ms
    })
}

fn unit_random() -> f64 {
    let bytes = random_bytes_16().unwrap_or([0u8; 16]);
    let mut head = [0u8; 8];
    head.copy_from_slice(bytes.get(..8).unwrap_or(&[0u8; 8]));
    (u64::from_be_bytes(head) >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(max_attempts: u32) -> RetryPolicy {
        RetryPolicy {
            max_attempts,
            initial_backoff_ms: 1,
            max_backoff_ms: 2,
            multiplier: 2.0,
            jitter: 0.1,
        }
    }

    #[test]
    fn retries_only_transient_failures() {
        let mut calls = 0u32;
        let res: Result<(), KeyError> = with_retry(&policy(3), || {
            calls += 1;
            Err(KeyError::unavailable("down", "retry"))
        });
        assert!(res.is_err());
        assert_eq!(calls, 3);

        let mut calls = 0u32;
        let res: Result<(), KeyError> = with_retry(&policy(3), || {
            calls += 1;
            Err(KeyError::denied("revoked", "restore"))
        });
        assert!(res.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn backoff_stays_under_the_cap_plus_jitter() {
        let p = RetryPolicy {
            max_attempts: 8,
            initial_backoff_ms: 50,
            max_backoff_ms: 1_500,
            multiplier: 2.0,
            jitter: 0.15,
        };
        for attempt in 1..10 {
            assert!(backoff(&p, attempt) <= Duration::from_millis(1_725));
        }
    }
}
