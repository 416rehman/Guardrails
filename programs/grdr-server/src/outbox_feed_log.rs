// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::OrgId;
use grdr_server_config::outbox_queries::{
    FEED_BACKLOG_COUNT_SQL, FEED_CURSOR_SQL, FEED_LOG_END_SQL,
};
use rusqlite::{OptionalExtension, params};

use super::store::{OutboxStore, sql_err};

/// One record of the event feed, kept until every destination has taken it and retention has passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedLogRow {
    pub seq: i64,
    pub stream: String,
    pub record_id: String,
    pub revision: u64,
    pub occurred_at_ms: i64,
    pub record_json: String,
}

/// A record to append; the log assigns its sequence number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFeedRow {
    pub stream: String,
    pub record_id: String,
    pub revision: u64,
    pub occurred_at_ms: i64,
    pub record_json: String,
}

impl OutboxStore {
    pub fn append_feed_rows(&self, org: &OrgId, rows: &[NewFeedRow]) -> Result<(), CodedError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(sql_err)?;
        for row in rows {
            tx.execute(
                "INSERT INTO feed_log
                   (organisation_id, stream, record_id, revision, occurred_at_ms, record_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    org.as_str(),
                    row.stream,
                    row.record_id,
                    i64::try_from(row.revision).unwrap_or(i64::MAX),
                    row.occurred_at_ms,
                    row.record_json
                ],
            )
            .map_err(sql_err)?;
        }
        tx.commit().map_err(sql_err)
    }

    pub fn read_feed_rows_after(
        &self,
        org: &OrgId,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<FeedLogRow>, CodedError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, stream, record_id, revision, occurred_at_ms, record_json
                 FROM feed_log WHERE organisation_id = ?1 AND seq > ?2 ORDER BY seq ASC LIMIT ?3",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(
                params![
                    org.as_str(),
                    after_seq,
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                |row| {
                    Ok(FeedLogRow {
                        seq: row.get(0)?,
                        stream: row.get(1)?,
                        record_id: row.get(2)?,
                        revision: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                        occurred_at_ms: row.get(4)?,
                        record_json: row.get(5)?,
                    })
                },
            )
            .map_err(sql_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    }

    /// The highest sequence number a destination has taken. A destination seen for the first
    /// time starts at the end of the log, so it never receives history.
    pub fn feed_cursor(&self, org: &OrgId, destination_id: &str) -> Result<i64, CodedError> {
        let conn = self.lock()?;
        let stored: Option<i64> = conn
            .query_row(
                FEED_CURSOR_SQL,
                params![org.as_str(), destination_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        if let Some(seq) = stored {
            return Ok(seq);
        }
        let end: i64 = conn
            .query_row(FEED_LOG_END_SQL, params![org.as_str()], |row| row.get(0))
            .map_err(sql_err)?;
        conn.execute(
            "INSERT INTO feed_cursor (organisation_id, destination_id, high_water_seq)
             VALUES (?1, ?2, ?3)",
            params![org.as_str(), destination_id, end],
        )
        .map_err(sql_err)?;
        Ok(end)
    }

    pub fn advance_feed_cursor(
        &self,
        org: &OrgId,
        destination_id: &str,
        seq: i64,
    ) -> Result<(), CodedError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE feed_cursor SET high_water_seq = ?3
             WHERE organisation_id = ?1 AND destination_id = ?2 AND high_water_seq < ?3",
            params![org.as_str(), destination_id, seq],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    /// Records waiting for a destination, and the sequence number at the end of the surplus when
    /// more than `keep` are waiting.
    pub fn feed_backlog(
        &self,
        org: &OrgId,
        after_seq: i64,
        keep: usize,
    ) -> Result<(usize, Option<i64>), CodedError> {
        let conn = self.lock()?;
        let waiting: i64 = conn
            .query_row(
                FEED_BACKLOG_COUNT_SQL,
                params![org.as_str(), after_seq],
                |row| row.get(0),
            )
            .map_err(sql_err)?;
        let waiting = usize::try_from(waiting).unwrap_or(usize::MAX);
        if waiting <= keep {
            return Ok((waiting, None));
        }
        let surplus = i64::try_from(waiting.saturating_sub(keep)).unwrap_or(i64::MAX);
        let drop_through: i64 = conn
            .query_row(
                "SELECT seq FROM feed_log WHERE organisation_id = ?1 AND seq > ?2
                 ORDER BY seq ASC LIMIT 1 OFFSET ?3",
                params![org.as_str(), after_seq, surplus.saturating_sub(1)],
                |row| row.get(0),
            )
            .map_err(sql_err)?;
        Ok((waiting, Some(drop_through)))
    }

    /// Time span of the log rows in `(after_seq, through_seq]`, for naming a dropped range.
    pub fn feed_span(
        &self,
        org: &OrgId,
        after_seq: i64,
        through_seq: i64,
    ) -> Result<(i64, i64), CodedError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT COALESCE(MIN(occurred_at_ms), 0), COALESCE(MAX(occurred_at_ms), 0)
             FROM feed_log WHERE organisation_id = ?1 AND seq > ?2 AND seq <= ?3",
            params![org.as_str(), after_seq, through_seq],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(sql_err)
    }

    /// Removes the rows up to `through_seq` and records the floor they leave, so a reader whose
    /// position is below it learns it missed them.
    pub fn prune_feed_log(&self, org: &OrgId, through_seq: i64) -> Result<(), CodedError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(sql_err)?;
        let removed: (Option<i64>, Option<i64>) = tx
            .query_row(
                "SELECT MAX(seq), MAX(occurred_at_ms) FROM feed_log
                 WHERE organisation_id = ?1 AND seq <= ?2",
                params![org.as_str(), through_seq],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(sql_err)?;
        if let (Some(seq), Some(occurred_at_ms)) = removed {
            tx.execute(
                "INSERT INTO feed_floor (organisation_id, removed_through_seq, removed_through_ms)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(organisation_id) DO UPDATE SET
                   removed_through_seq = MAX(removed_through_seq, excluded.removed_through_seq),
                   removed_through_ms = MAX(removed_through_ms, excluded.removed_through_ms)",
                params![org.as_str(), seq, occurred_at_ms],
            )
            .map_err(sql_err)?;
            tx.execute(
                "DELETE FROM feed_log WHERE organisation_id = ?1 AND seq <= ?2",
                params![org.as_str(), through_seq],
            )
            .map_err(sql_err)?;
        }
        tx.commit().map_err(sql_err)
    }

    /// The lowest cursor among the given destinations, or the end of the log when none are given.
    pub fn lowest_feed_cursor(
        &self,
        org: &OrgId,
        destination_ids: &[String],
    ) -> Result<i64, CodedError> {
        let mut lowest: Option<i64> = None;
        for id in destination_ids {
            let seq = self.feed_cursor(org, id)?;
            lowest = Some(lowest.map_or(seq, |current| current.min(seq)));
        }
        if let Some(seq) = lowest {
            return Ok(seq);
        }
        let conn = self.lock()?;
        conn.query_row(FEED_LOG_END_SQL, params![org.as_str()], |row| row.get(0))
            .map_err(sql_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StorageBackend;

    fn row(id: &str) -> NewFeedRow {
        NewFeedRow {
            stream: "finding".to_owned(),
            record_id: id.to_owned(),
            revision: 1,
            occurred_at_ms: 1_000,
            record_json: "{}".to_owned(),
        }
    }

    #[test]
    fn a_new_destination_starts_at_the_end_and_pruning_keeps_what_is_still_wanted() {
        let (_, store) = super::super::bootstrap::open_journal_and_store(&StorageBackend::Memory)
            .expect("store");
        let org = OrgId::new("org_a").expect("org");
        store
            .append_feed_rows(&org, &[row("a"), row("b"), row("c")])
            .expect("append");
        assert_eq!(store.feed_cursor(&org, "late").expect("cursor"), 3);
        assert_eq!(store.feed_cursor(&org, "late").expect("cursor"), 3);
        store.append_feed_rows(&org, &[row("d")]).expect("append");
        let waiting = store.read_feed_rows_after(&org, 3, 10).expect("rows");
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].record_id, "d");

        let (count, drop_through) = store.feed_backlog(&org, 0, 1).expect("backlog");
        assert_eq!(count, 4);
        assert_eq!(drop_through, Some(3), "all but the newest are surplus");

        store.advance_feed_cursor(&org, "late", 4).expect("advance");
        let lowest = store
            .lowest_feed_cursor(&org, &["late".to_owned()])
            .expect("lowest");
        store.prune_feed_log(&org, lowest).expect("prune");
        assert!(
            store
                .read_feed_rows_after(&org, 0, 10)
                .expect("rows")
                .is_empty()
        );
    }
}
