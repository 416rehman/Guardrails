// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What a feed reader needs from the feed log: a window of records after a position, the place
//! retention has cut the log, and where the next cut falls.

use grdr_model::CodedError;
use grdr_ports::OrgId;
use grdr_server_config::outbox_queries::FEED_LOG_END_SQL;
use rusqlite::types::Value;
use rusqlite::{OptionalExtension, params, params_from_iter};

use super::feed_log::FeedLogRow;
use super::store::{OutboxStore, sql_err};

/// Where retention has cut an organisation's log: every record up to `seq` is gone, and
/// `occurred_at_ms` is when the newest of them happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedFloor {
    pub seq: i64,
    pub occurred_at_ms: i64,
}

pub struct FeedQuery<'a> {
    pub after_seq: i64,
    pub streams: &'a [String],
    pub occurred_from_ms: Option<i64>,
    pub occurred_until_ms: Option<i64>,
    pub limit: usize,
}

/// The records a read matched, read together with the floor and the end of the log so the three
/// agree.
pub struct FeedWindow {
    pub rows: Vec<FeedLogRow>,
    pub has_more: bool,
    pub floor: Option<FeedFloor>,
    /// The newest sequence the organisation has used, kept or removed.
    pub end_seq: i64,
}

/// How long and how much of an organisation's log retention keeps.
#[derive(Debug, Clone, Copy)]
pub struct FeedRetention {
    pub oldest_kept_ms: i64,
    pub most_kept: usize,
}

impl OutboxStore {
    pub fn read_feed_window(
        &self,
        org: &OrgId,
        query: &FeedQuery<'_>,
    ) -> Result<FeedWindow, CodedError> {
        let conn = self.lock()?;
        let floor = conn
            .query_row(
                "SELECT removed_through_seq, removed_through_ms FROM feed_floor
                 WHERE organisation_id = ?1",
                params![org.as_str()],
                |row| {
                    Ok(FeedFloor {
                        seq: row.get(0)?,
                        occurred_at_ms: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(sql_err)?;
        let newest: i64 = conn
            .query_row(FEED_LOG_END_SQL, params![org.as_str()], |row| row.get(0))
            .map_err(sql_err)?;
        let (sql, values) = window_sql(org, query);
        let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
        let mut rows = stmt
            .query_map(params_from_iter(values), |row| {
                Ok(FeedLogRow {
                    seq: row.get(0)?,
                    stream: row.get(1)?,
                    record_id: row.get(2)?,
                    revision: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                    occurred_at_ms: row.get(4)?,
                    record_json: row.get(5)?,
                })
            })
            .map_err(sql_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sql_err)?;
        let has_more = rows.len() > query.limit;
        rows.truncate(query.limit);
        Ok(FeedWindow {
            rows,
            has_more,
            end_seq: newest.max(floor.map_or(0, |f| f.seq)),
            floor,
        })
    }

    /// The highest sequence retention may remove: the records older than the window or beyond
    /// the most it keeps. Only a prefix of the log goes, so the floor names everything removed.
    pub fn feed_retention_cut(
        &self,
        org: &OrgId,
        retention: &FeedRetention,
    ) -> Result<i64, CodedError> {
        let conn = self.lock()?;
        let first_in_window: Option<i64> = conn
            .query_row(
                "SELECT MIN(seq) FROM feed_log WHERE organisation_id = ?1 AND occurred_at_ms >= ?2",
                params![org.as_str(), retention.oldest_kept_ms],
                |row| row.get(0),
            )
            .map_err(sql_err)?;
        let by_age = match first_in_window {
            Some(seq) => seq.saturating_sub(1),
            None => conn
                .query_row(FEED_LOG_END_SQL, params![org.as_str()], |row| row.get(0))
                .map_err(sql_err)?,
        };
        let beyond_most: Option<i64> = conn
            .query_row(
                "SELECT seq FROM feed_log WHERE organisation_id = ?1
                 ORDER BY seq DESC LIMIT 1 OFFSET ?2",
                params![
                    org.as_str(),
                    i64::try_from(retention.most_kept).unwrap_or(i64::MAX)
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        Ok(by_age.max(beyond_most.unwrap_or(0)))
    }
}

fn window_sql(org: &OrgId, query: &FeedQuery<'_>) -> (String, Vec<Value>) {
    let mut sql = String::from(
        "SELECT seq, stream, record_id, revision, occurred_at_ms, record_json
         FROM feed_log WHERE organisation_id = ?1 AND seq > ?2",
    );
    let mut values = vec![
        Value::Text(org.as_str().to_owned()),
        Value::Integer(query.after_seq),
    ];
    if !query.streams.is_empty() {
        let marks: Vec<String> = (0..query.streams.len())
            .map(|i| format!("?{}", values.len().saturating_add(i).saturating_add(1)))
            .collect();
        sql.push_str(&format!(" AND stream IN ({})", marks.join(", ")));
        values.extend(query.streams.iter().cloned().map(Value::Text));
    }
    if let Some(from) = query.occurred_from_ms {
        values.push(Value::Integer(from));
        sql.push_str(&format!(" AND occurred_at_ms >= ?{}", values.len()));
    }
    if let Some(until) = query.occurred_until_ms {
        values.push(Value::Integer(until));
        sql.push_str(&format!(" AND occurred_at_ms < ?{}", values.len()));
    }
    values.push(Value::Integer(
        i64::try_from(query.limit.saturating_add(1)).unwrap_or(i64::MAX),
    ));
    sql.push_str(&format!(" ORDER BY seq ASC LIMIT ?{}", values.len()));
    (sql, values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StorageBackend;
    use crate::store::outbox::feed_log::NewFeedRow;

    fn row(stream: &str, id: &str, occurred_at_ms: i64) -> NewFeedRow {
        NewFeedRow {
            stream: stream.to_owned(),
            record_id: id.to_owned(),
            revision: 1,
            occurred_at_ms,
            record_json: "{}".to_owned(),
        }
    }

    fn query(after_seq: i64, limit: usize) -> FeedQuery<'static> {
        FeedQuery {
            after_seq,
            streams: &[],
            occurred_from_ms: None,
            occurred_until_ms: None,
            limit,
        }
    }

    fn open(backend: &StorageBackend) -> OutboxStore {
        super::super::bootstrap::open_journal_and_store(backend)
            .expect("store")
            .1
    }

    fn org(id: &str) -> OrgId {
        OrgId::new(id).expect("org")
    }

    #[test]
    fn a_window_holds_the_organisations_own_records_after_the_position() {
        let store = open(&StorageBackend::Memory);
        let (mine, other) = (org("org_a"), org("org_b"));
        store
            .append_feed_rows(&mine, &[row("finding", "a1", 10), row("audit", "a2", 20)])
            .expect("append");
        store
            .append_feed_rows(&other, &[row("finding", "b1", 15)])
            .expect("append");
        store
            .append_feed_rows(&mine, &[row("finding", "a3", 30)])
            .expect("append");

        let all = store.read_feed_window(&mine, &query(0, 10)).expect("read");
        let ids: Vec<_> = all.rows.iter().map(|r| r.record_id.as_str()).collect();
        assert_eq!(ids, ["a1", "a2", "a3"]);
        assert!(!all.has_more);
        assert_eq!(all.end_seq, 4);

        let first = store.read_feed_window(&mine, &query(0, 2)).expect("read");
        assert_eq!(first.rows.len(), 2);
        assert!(first.has_more);
        let after = first.rows.last().map_or(0, |r| r.seq);
        let rest = store
            .read_feed_window(&mine, &query(after, 2))
            .expect("read");
        assert_eq!(rest.rows.len(), 1);
        assert_eq!(rest.rows[0].record_id, "a3");
    }

    #[test]
    fn a_window_narrows_by_stream_and_by_time() {
        let store = open(&StorageBackend::Memory);
        let o = org("org_a");
        store
            .append_feed_rows(
                &o,
                &[
                    row("finding", "f1", 10),
                    row("audit", "u1", 20),
                    row("finding", "f2", 30),
                ],
            )
            .expect("append");
        let streams = ["finding".to_owned()];
        let findings = store
            .read_feed_window(
                &o,
                &FeedQuery {
                    streams: &streams,
                    ..query(0, 10)
                },
            )
            .expect("read");
        assert_eq!(findings.rows.len(), 2);
        let ranged = store
            .read_feed_window(
                &o,
                &FeedQuery {
                    occurred_from_ms: Some(20),
                    occurred_until_ms: Some(30),
                    ..query(0, 10)
                },
            )
            .expect("read");
        let ids: Vec<_> = ranged.rows.iter().map(|r| r.record_id.as_str()).collect();
        assert_eq!(ids, ["u1"], "from is inclusive and until is exclusive");
    }

    #[test]
    fn pruning_leaves_a_floor_naming_what_was_removed() {
        let store = open(&StorageBackend::Memory);
        let o = org("org_a");
        store
            .append_feed_rows(
                &o,
                &[
                    row("finding", "a", 10),
                    row("finding", "b", 20),
                    row("finding", "c", 30),
                ],
            )
            .expect("append");
        assert_eq!(
            store
                .read_feed_window(&o, &query(0, 10))
                .expect("read")
                .floor,
            None
        );

        store.prune_feed_log(&o, 2).expect("prune");
        let window = store.read_feed_window(&o, &query(0, 10)).expect("read");
        assert_eq!(
            window.floor,
            Some(FeedFloor {
                seq: 2,
                occurred_at_ms: 20
            })
        );
        assert_eq!(window.rows.len(), 1);

        store.prune_feed_log(&o, 1).expect("prune");
        let again = store.read_feed_window(&o, &query(0, 10)).expect("read");
        assert_eq!(
            again.floor, window.floor,
            "a smaller prune never lowers the floor"
        );

        store.prune_feed_log(&o, 3).expect("prune");
        let emptied = store.read_feed_window(&o, &query(0, 10)).expect("read");
        assert!(emptied.rows.is_empty());
        assert_eq!(emptied.end_seq, 3, "the end survives an emptied log");
    }

    #[test]
    fn retention_removes_only_a_prefix_of_old_or_surplus_records() {
        let store = open(&StorageBackend::Memory);
        let o = org("org_a");
        store
            .append_feed_rows(
                &o,
                &[
                    row("finding", "old1", 10),
                    row("finding", "old2", 20),
                    row("finding", "fresh1", 100),
                    row("finding", "late_but_old", 15),
                    row("finding", "fresh2", 110),
                ],
            )
            .expect("append");
        let by_age = FeedRetention {
            oldest_kept_ms: 50,
            most_kept: 100,
        };
        assert_eq!(
            store.feed_retention_cut(&o, &by_age).expect("cut"),
            2,
            "an old record behind a fresh one stays, so the floor names everything removed"
        );
        let by_count = FeedRetention {
            oldest_kept_ms: 0,
            most_kept: 2,
        };
        assert_eq!(store.feed_retention_cut(&o, &by_count).expect("cut"), 3);
        let keeps_all = FeedRetention {
            oldest_kept_ms: 0,
            most_kept: 100,
        };
        assert_eq!(store.feed_retention_cut(&o, &keeps_all).expect("cut"), 0);
    }

    #[test]
    fn the_floor_and_the_records_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("grdr-feed-read-{}", uuid::Uuid::now_v7()));
        let backend = StorageBackend::Disk(dir.clone());
        let o = org("org_a");
        {
            let store = open(&backend);
            store
                .append_feed_rows(
                    &o,
                    &[
                        row("finding", "a", 10),
                        row("finding", "b", 20),
                        row("finding", "c", 30),
                    ],
                )
                .expect("append");
            store.prune_feed_log(&o, 1).expect("prune");
        }
        let reopened = open(&backend);
        let window = reopened.read_feed_window(&o, &query(0, 10)).expect("read");
        assert_eq!(window.floor.map(|f| f.seq), Some(1));
        let ids: Vec<_> = window.rows.iter().map(|r| r.record_id.as_str()).collect();
        assert_eq!(ids, ["b", "c"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
