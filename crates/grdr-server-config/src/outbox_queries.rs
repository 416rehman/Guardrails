// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared SQLite outbox queries and status declarations. `grdr-server` reads pending jobs
//! and feed cursors with these, and `grdr server migrate` refuses pending state by the
//! exact same rules, so the two cannot drift apart.

/// Job kind prefix for outbox delivery jobs in the embedded journal.
pub const OUTBOX_JOB_KIND: &str = "outbox.deliver";
pub const OUTBOX_JOB_KIND_PREFIX: &str = "outbox.deliver.";
pub const OUTBOX_JOB_KIND_LIKE: &str = "outbox.deliver.%";

/// `status_tag` values in `job` that mean a delivery is still waiting or in flight.
pub const PENDING_JOB_STATUS_TAGS: &[&str] = &["queued", "running"];

/// SQL predicate matching pending outbox delivery rows in `job`.
pub const PENDING_OUTBOX_JOBS_WHERE_SQL: &str =
    "kind LIKE 'outbox.deliver.%' AND status_tag IN ('queued', 'running')";

/// Cursor query for a destination's highest delivered feed sequence.
pub const FEED_CURSOR_SQL: &str =
    "SELECT high_water_seq FROM feed_cursor WHERE organisation_id = ?1 AND destination_id = ?2";

/// Highest sequence recorded in `feed_log` for an organisation; a destination without a
/// cursor row starts here so it does not replay history.
pub const FEED_LOG_END_SQL: &str =
    "SELECT COALESCE(MAX(seq), 0) FROM feed_log WHERE organisation_id = ?1";

/// Count of feed records waiting past `after_seq`.
pub const FEED_BACKLOG_COUNT_SQL: &str =
    "SELECT COUNT(*) FROM feed_log WHERE organisation_id = ?1 AND seq > ?2";

/// Waiting feed records for `(organisation_id, destination_id)` without creating a cursor
/// row, applying the server's rule that an uninitialized destination starts at the end of
/// the log.
pub const FEED_DESTINATION_BACKLOG_SQL: &str = "SELECT COUNT(*) FROM feed_log
    WHERE organisation_id = ?1
      AND seq > COALESCE(
          (SELECT high_water_seq FROM feed_cursor WHERE organisation_id = ?1 AND destination_id = ?2),
          (SELECT COALESCE(MAX(seq), 0) FROM feed_log WHERE organisation_id = ?1)
      )";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbox_job_predicate_matches_declared_kind_and_statuses() {
        assert_eq!(OUTBOX_JOB_KIND_PREFIX, format!("{OUTBOX_JOB_KIND}."));
        assert_eq!(OUTBOX_JOB_KIND_LIKE, format!("{OUTBOX_JOB_KIND}.%"));
        let tags = PENDING_JOB_STATUS_TAGS
            .iter()
            .map(|tag| format!("'{tag}'"))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(
            PENDING_OUTBOX_JOBS_WHERE_SQL,
            format!("kind LIKE '{OUTBOX_JOB_KIND_LIKE}' AND status_tag IN ({tags})")
        );
    }
}
