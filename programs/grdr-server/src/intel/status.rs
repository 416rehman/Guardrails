// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_schema::limits::IntelLimits;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::store::AppState;
use crate::store::kv::{Expect, KvError};

const KV_NAMESPACE: &str = "intel_mirror";

/// What the last good refresh of a feed read and published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Refreshed {
    pub(super) at: Timestamp,
    /// When the mirror read the source: the age intelligence is judged by (`design/14` section 7).
    pub(super) as_of: Timestamp,
    pub(super) records_read: usize,
    pub(super) records_published: usize,
    pub(super) records_skipped: usize,
    /// True when the source held more records than one pack carries.
    pub(super) truncated: bool,
    pub(super) pack_version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub(super) enum AttemptResult {
    Succeeded,
    Failed { code: String, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Attempt {
    pub(super) at: Timestamp,
    #[serde(flatten)]
    pub(super) result: AttemptResult,
}

/// Where a feed stands: the latest attempt and the latest one that worked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct FeedStatus {
    pub(super) feed_id: String,
    pub(super) last_attempt: Attempt,
    pub(super) last_good: Option<Refreshed>,
}

impl FeedStatus {
    pub(super) fn after(
        previous: Option<&Self>,
        feed_id: &str,
        at: Timestamp,
        outcome: Result<Refreshed, CodedError>,
    ) -> Self {
        let carried = previous.and_then(|status| status.last_good.clone());
        match outcome {
            Ok(refreshed) => Self {
                feed_id: feed_id.to_owned(),
                last_attempt: Attempt {
                    at,
                    result: AttemptResult::Succeeded,
                },
                last_good: Some(refreshed),
            },
            Err(err) => Self {
                feed_id: feed_id.to_owned(),
                last_attempt: Attempt {
                    at,
                    result: AttemptResult::Failed {
                        code: err.code.to_string(),
                        reason: err.message,
                    },
                },
                last_good: carried,
            },
        }
    }

    /// The earliest time the feed should be tried again.
    pub(super) fn due_at(&self, interval_secs: u64, limits: &IntelLimits) -> Timestamp {
        let wait_secs = match self.last_attempt.result {
            AttemptResult::Succeeded => interval_secs,
            AttemptResult::Failed { .. } => interval_secs.min(limits.mirror_interval_min_s),
        };
        let wait = SignedDuration::from_secs(i64::try_from(wait_secs).unwrap_or(i64::MAX));
        self.last_attempt
            .at
            .checked_add(wait)
            .unwrap_or(Timestamp::MAX)
    }

    pub(super) fn is_due(
        status: Option<&Self>,
        interval_secs: u64,
        limits: &IntelLimits,
        now: Timestamp,
    ) -> bool {
        status.is_none_or(|status| now >= status.due_at(interval_secs, limits))
    }

    /// True when the latest attempt failed the same way `previous` did, so it adds no news.
    pub(super) fn repeats_failure_of(&self, previous: Option<&Self>) -> bool {
        match (
            &self.last_attempt.result,
            previous.map(|p| &p.last_attempt.result),
        ) {
            (
                AttemptResult::Failed { code, reason },
                Some(AttemptResult::Failed {
                    code: previous_code,
                    reason: previous_reason,
                }),
            ) => code == previous_code && reason == previous_reason,
            _ => false,
        }
    }

    /// One line for the audit trail and the log: what was read, published and how fresh.
    pub(super) fn summary(&self, feed_title: &str) -> String {
        match (&self.last_attempt.result, &self.last_good) {
            (AttemptResult::Succeeded, Some(good)) => format!(
                "Refreshed {feed_title}: read {} records, published {} as of {}{}.",
                good.records_read,
                good.records_published,
                good.as_of,
                if good.truncated {
                    ", truncated to fit the pack"
                } else {
                    ""
                },
            ),
            (AttemptResult::Succeeded, None) => format!("Refreshed {feed_title}."),
            (AttemptResult::Failed { code, reason }, good) => format!(
                "Refreshing {feed_title} failed ({code}): {reason} {}",
                good.as_ref().map_or_else(
                    || "No earlier refresh succeeded.".to_owned(),
                    |good| format!("Devices keep the pack as of {}.", good.as_of),
                ),
            ),
        }
    }
}

fn kv_error(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { .. } => CodedError::new(
            grdr_model::error::CODE_CONFLICT,
            "Intel mirror status changed concurrently.",
            "Retry the refresh.",
        ),
    }
}

impl AppState {
    pub(super) fn load_feed_status(&self, feed_id: &str) -> Result<Option<FeedStatus>, CodedError> {
        self.kv
            .get::<FeedStatus>(KV_NAMESPACE, &status_key(feed_id))
            .map(|row| row.map(|row| row.value))
            .map_err(kv_error)
    }

    pub(super) fn save_feed_status(&self, status: &FeedStatus) -> Result<(), CodedError> {
        self.kv
            .put(
                KV_NAMESPACE,
                &status_key(&status.feed_id),
                Expect::Any,
                status,
            )
            .map(drop)
            .map_err(kv_error)
    }
}

fn status_key(feed_id: &str) -> String {
    format!("status/{feed_id}")
}
