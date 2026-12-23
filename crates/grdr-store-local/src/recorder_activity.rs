// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Keyset reads of one local account's records of one kind from the flight recorder, for
//! Activity.

use std::sync::OnceLock;
use std::time::Duration;

use grdr_schema::limits::{ActivityLimits, load_embedded_limits};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};

use crate::fs_hardening::redact_path_label;
use crate::recorder::{
    FlightRecorderDb, MAX_DECOMPRESSED_RECORD_BYTES, RecordedEntry, RecorderError,
};
use crate::recorder_retention::ensure_sqlite_family_not_symlink;
use crate::zstd_frame::decompress_zstd_frame;

static ACTIVITY_LIMITS: OnceLock<Result<ActivityLimits, String>> = OnceLock::new();

/// The local account a record belongs to (an account key such as `uid=1000;sid=`) and the key
/// one record is found by within that account's records of its kind.
#[derive(Debug, Clone, Copy, Default)]
pub struct RecordOwner<'a> {
    pub account: &'a str,
    pub key: &'a str,
}

impl FlightRecorderDb {
    /// A second, read-only connection to the same recorder, so a long Activity read never holds
    /// the writer (and the daemon state that owns it) while it scans.
    pub fn open_reader(&self) -> Result<Self, RecorderError> {
        let limits = activity_limits()?;
        ensure_sqlite_family_not_symlink(&self.db_path)?;
        let conn = Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| RecorderError::Sqlite {
            detail: format!("open reader {}: {err}", redact_path_label(&self.db_path)),
        })?;
        conn.busy_timeout(Duration::from_millis(limits.local_reader_busy_timeout_ms))
            .map_err(sqlite)?;
        Ok(Self {
            conn,
            db_path: self.db_path.clone(),
            cache_cap_bytes: self.cache_cap_bytes,
            approx_bytes: self.approx_bytes,
        })
    }

    /// Records of `kind` owned by `owner` with `since <= ts <= until`, after `(ts, id)` in
    /// `(ts, id)` order.
    pub fn query_owned_after(
        &self,
        kind: &str,
        owner: &str,
        since_unix_s: i64,
        until_unix_s: i64,
        after: (i64, i64),
        limit: usize,
    ) -> Result<Vec<RecordedEntry>, RecorderError> {
        let max_page = usize::try_from(activity_limits()?.local_max_page).unwrap_or(usize::MAX);
        if limit == 0 || limit > max_page {
            return Err(RecorderError::InvalidArgument {
                detail: format!("query limit {limit} out of 1..={max_page}"),
            });
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, ts_unix_s, lane, kind, session_id, payload_zstd \
                 FROM recorder_events \
                 WHERE kind = ?1 AND owner = ?2 AND ts_unix_s >= ?3 AND ts_unix_s <= ?4 \
                   AND (ts_unix_s > ?5 OR (ts_unix_s = ?5 AND id > ?6)) \
                 ORDER BY ts_unix_s ASC, id ASC LIMIT ?7",
            )
            .map_err(sqlite)?;
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(
                params![
                    kind,
                    owner,
                    since_unix_s,
                    until_unix_s,
                    after.0,
                    after.1,
                    lim
                ],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                    ))
                },
            )
            .map_err(sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ts_unix_s, lane, kind, session_id, blob) = row.map_err(sqlite)?;
            out.push(RecordedEntry {
                id,
                ts_unix_s,
                lane,
                kind,
                session_id,
                payload: decompress_zstd_frame(&blob, MAX_DECOMPRESSED_RECORD_BYTES)?,
            });
        }
        Ok(out)
    }

    /// The newest record of `kind` the account holds under `owner.key`, from the index.
    pub fn query_owned_by_key(
        &self,
        kind: &str,
        owner: RecordOwner<'_>,
    ) -> Result<Option<RecordedEntry>, RecorderError> {
        if owner.key.is_empty() {
            return Ok(None);
        }
        let found = self
            .conn
            .query_row(
                "SELECT id, ts_unix_s, lane, kind, session_id, payload_zstd \
                 FROM recorder_events \
                 WHERE kind = ?1 AND owner = ?2 AND record_key = ?3 \
                 ORDER BY id DESC LIMIT 1",
                params![kind, owner.account, owner.key],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(sqlite)?;
        found
            .map(|(id, ts_unix_s, lane, kind, session_id, blob)| {
                Ok(RecordedEntry {
                    id,
                    ts_unix_s,
                    lane,
                    kind,
                    session_id,
                    payload: decompress_zstd_frame(&blob, MAX_DECOMPRESSED_RECORD_BYTES)?,
                })
            })
            .transpose()
    }

    /// The id of the newest record of `kind` owned by `owner`, or 0 when it holds none.
    pub fn head_seq_owned(&self, kind: &str, owner: &str) -> Result<u64, RecorderError> {
        let max_id: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(id), 0) FROM recorder_events WHERE kind = ?1 AND owner = ?2",
                params![kind, owner],
                |r| r.get(0),
            )
            .map_err(sqlite)?;
        Ok(u64::try_from(max_id).unwrap_or(0))
    }

    /// How many records of `kind` owned by `owner` have `since <= ts <= until`, from the index.
    pub fn count_owned(
        &self,
        kind: &str,
        owner: &str,
        since_unix_s: i64,
        until_unix_s: i64,
    ) -> Result<u64, RecorderError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM recorder_events \
                 WHERE kind = ?1 AND owner = ?2 AND ts_unix_s >= ?3 AND ts_unix_s <= ?4",
                params![kind, owner, since_unix_s, until_unix_s],
                |r| r.get(0),
            )
            .map_err(sqlite)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }
}

fn activity_limits() -> Result<&'static ActivityLimits, RecorderError> {
    ACTIVITY_LIMITS
        .get_or_init(|| {
            load_embedded_limits()
                .map(|c| c.activity)
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|detail| RecorderError::InvalidArgument {
            detail: format!("embedded activity limits unavailable: {detail}"),
        })
}

fn sqlite(err: rusqlite::Error) -> RecorderError {
    RecorderError::Sqlite {
        detail: err.to_string(),
    }
}

/// Adds the `owner` and `record_key` columns to a recorder created before records carried
/// them, and the indexes owned reads use.
pub(crate) fn ensure_owner_columns(conn: &Connection) -> Result<(), RecorderError> {
    for (column, ddl) in [
        (
            "owner",
            "ALTER TABLE recorder_events ADD COLUMN owner TEXT NOT NULL DEFAULT ''",
        ),
        (
            "record_key",
            "ALTER TABLE recorder_events ADD COLUMN record_key TEXT NOT NULL DEFAULT ''",
        ),
    ] {
        let present = conn
            .prepare("SELECT 1 FROM pragma_table_info('recorder_events') WHERE name = ?1")
            .and_then(|mut stmt| stmt.exists([column]))
            .map_err(sqlite)?;
        if !present {
            conn.execute_batch(ddl).map_err(sqlite)?;
        }
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_recorder_kind_owner_ts \
         ON recorder_events (kind, owner, ts_unix_s, id); \
         CREATE INDEX IF NOT EXISTS idx_recorder_kind_owner_key \
         ON recorder_events (kind, owner, record_key)",
    )
    .map_err(sqlite)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn temp_db() -> std::path::PathBuf {
        static NEXT_DB_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT_DB_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "grdr-recorder-owner-{}-{}-{id}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("recorder.db")
    }

    #[test]
    fn a_recorder_without_owners_gains_the_columns_and_its_rows_belong_to_nobody() {
        let path = temp_db();
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        let old = Connection::open(&path).expect("open");
        old.execute_batch(
            "CREATE TABLE recorder_events (id INTEGER PRIMARY KEY AUTOINCREMENT, \
             ts_unix_s INTEGER NOT NULL, lane TEXT NOT NULL, kind TEXT NOT NULL, \
             session_id TEXT NOT NULL, payload_zstd BLOB NOT NULL);",
        )
        .expect("old schema");
        drop(old);
        let mut db = FlightRecorderDb::open(&path).expect("reopen");
        db.append_event(100, "decision", "receipt", "s", b"{}")
            .expect("unowned");
        let owner = RecordOwner {
            account: "uid=1;sid=",
            key: "att_1",
        };
        db.append_owned_event(100, "decision", "receipt", "s", owner, b"{}")
            .expect("owned");
        let reader = db.open_reader().expect("reader");
        assert_eq!(
            reader
                .count_owned("receipt", "uid=1;sid=", 0, 200)
                .expect("count"),
            1
        );
        assert_eq!(
            reader
                .count_owned("receipt", "uid=2;sid=", 0, 200)
                .expect("count"),
            0
        );
        let rows = reader
            .query_owned_after("receipt", "uid=1;sid=", 0, 200, (i64::MIN, i64::MIN), 10)
            .expect("rows");
        assert_eq!(rows.len(), 1);
        let by_key = |account, key| {
            reader
                .query_owned_by_key("receipt", RecordOwner { account, key })
                .expect("lookup")
                .map(|e| e.id)
        };
        assert_eq!(by_key("uid=1;sid=", "att_1"), Some(rows[0].id));
        assert_eq!(by_key("uid=2;sid=", "att_1"), None, "another account's key");
        assert_eq!(by_key("uid=1;sid=", ""), None);
        drop((reader, db));
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }
}
