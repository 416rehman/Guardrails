// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

const SECONDS_PER_HOUR: i64 = 3600;
const WINDOW_HOURS: i64 = 24;

struct HourBucket {
    hour: i64,
    spans: u64,
}

/// Trace spans each organisation's collectors have been handed, counted by the hour so the
/// last 24 hours can be read without keeping a record per batch. The count lives in memory: a
/// restart starts it again from zero, while the batches themselves stay in the durable queue.
#[derive(Clone, Default)]
pub(crate) struct AcceptedSpans {
    windows: Arc<Mutex<BTreeMap<String, VecDeque<HourBucket>>>>,
}

impl AcceptedSpans {
    pub(crate) fn record(&self, org: &str, spans: u64, now_secs: i64) {
        let hour = now_secs.div_euclid(SECONDS_PER_HOUR);
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        let window = windows.entry(org.to_owned()).or_default();
        expire(window, hour);
        match window.back_mut() {
            Some(bucket) if bucket.hour == hour => {
                bucket.spans = bucket.spans.saturating_add(spans);
            }
            _ => window.push_back(HourBucket { hour, spans }),
        }
    }

    pub(crate) fn last_24h(&self, org: &str, now_secs: i64) -> u64 {
        let hour = now_secs.div_euclid(SECONDS_PER_HOUR);
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(window) = windows.get_mut(org) else {
            return 0;
        };
        expire(window, hour);
        window
            .iter()
            .fold(0_u64, |total, bucket| total.saturating_add(bucket.spans))
    }
}

fn expire(window: &mut VecDeque<HourBucket>, current_hour: i64) {
    let oldest_kept = current_hour.saturating_sub(WINDOW_HOURS.saturating_sub(1));
    while window
        .front()
        .is_some_and(|bucket| bucket.hour < oldest_kept)
    {
        window.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = SECONDS_PER_HOUR;

    #[test]
    fn nothing_counted_reads_zero() {
        assert_eq!(AcceptedSpans::default().last_24h("org-a", 10 * HOUR), 0);
    }

    #[test]
    fn spans_add_up_within_the_window_and_age_out_after_it() {
        let counters = AcceptedSpans::default();
        counters.record("org-a", 3, 100 * HOUR);
        counters.record("org-a", 4, 100 * HOUR + 5);
        counters.record("org-a", 5, 110 * HOUR);
        assert_eq!(counters.last_24h("org-a", 110 * HOUR), 12);
        assert_eq!(counters.last_24h("org-a", 123 * HOUR + 1), 12);
        assert_eq!(counters.last_24h("org-a", 124 * HOUR), 5);
        assert_eq!(counters.last_24h("org-a", 134 * HOUR), 0);
    }

    #[test]
    fn organisations_never_see_each_others_counts() {
        let counters = AcceptedSpans::default();
        counters.record("org-a", 9, 5 * HOUR);
        assert_eq!(counters.last_24h("org-b", 5 * HOUR), 0);
        assert_eq!(counters.last_24h("org-a", 5 * HOUR), 9);
    }

    #[test]
    fn counts_saturate_instead_of_wrapping() {
        let counters = AcceptedSpans::default();
        counters.record("org-a", u64::MAX, HOUR);
        counters.record("org-a", 10, HOUR);
        assert_eq!(counters.last_24h("org-a", HOUR), u64::MAX);
    }
}
