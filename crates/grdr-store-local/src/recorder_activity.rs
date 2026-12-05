// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Keyset reads of one record kind from the flight recorder, for Activity.

use rusqlite::params;

use crate::recorder::{
    FlightRecorderDb, MAX_DECOMPRESSED_RECORD_BYTES, RecordedEntry, RecorderError,
};
use crate::zstd_frame::decompress_zstd_frame;

const MAX_PAGE: usize = 10_000;

fn sqlite(err: rusqlite::Error) -> RecorderError {
    RecorderError::Sqlite {
        detail: err.to_string(),
    }
}

impl FlightRecorderDb {
    /// Records of `kind` with `since <= ts <= until`, after `(ts, id)` in `(ts, id)` order.
    pub fn query_kind_after(
        &self,
        kind: &str,
        since_unix_s: i64,
        until_unix_s: i64,
        after: (i64, i64),
        limit: usize,
    ) -> Result<Vec<RecordedEntry>, RecorderError> {
        if limit == 0 || limit > MAX_PAGE {
            return Err(RecorderError::InvalidArgument {
                detail: format!("query limit {limit} out of 1..={MAX_PAGE}"),
            });
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, ts_unix_s, lane, kind, session_id, payload_zstd \
                 FROM recorder_events \
                 WHERE kind = ?1 AND ts_unix_s >= ?2 AND ts_unix_s <= ?3 \
                   AND (ts_unix_s > ?4 OR (ts_unix_s = ?4 AND id > ?5)) \
                 ORDER BY ts_unix_s ASC, id ASC LIMIT ?6",
            )
            .map_err(sqlite)?;
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(
                params![kind, since_unix_s, until_unix_s, after.0, after.1, lim],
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

    /// How many records of `kind` have `since <= ts <= until`, from the time index.
    pub fn count_kind(
        &self,
        kind: &str,
        since_unix_s: i64,
        until_unix_s: i64,
    ) -> Result<u64, RecorderError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM recorder_events \
                 WHERE kind = ?1 AND ts_unix_s >= ?2 AND ts_unix_s <= ?3",
                params![kind, since_unix_s, until_unix_s],
                |r| r.get(0),
            )
            .map_err(sqlite)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }
}
