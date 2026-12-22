// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use parquet::bloom_filter::Sbbf;
use rusqlite::{Connection, OptionalExtension};

use grdr_model::CodedError;
use grdr_ports::{CODE_LAKE_IO, OrgId, RetentionClass};

use crate::lake_columns::LakeColumns;
use crate::query_shape::QueryShape;
use crate::schema::lake_sql_err;
use crate::segment_read::RowGroupCondition;

/// A committed segment a query may have to read, as the catalogue describes it.
#[derive(Debug, Clone)]
pub(crate) struct SegmentCandidate {
    pub(crate) org_id: OrgId,
    pub(crate) segment_id: String,
    pub(crate) object_key: String,
    pub(crate) class: RetentionClass,
    pub(crate) day: String,
    pub(crate) row_count: u64,
    pub(crate) size_bytes: u64,
    pub(crate) footer_len: u64,
}

struct SegmentRow {
    candidate: SegmentCandidate,
    sessions_json: String,
    min_observed_ms: i64,
    max_observed_ms: i64,
}

/// Lists the segments of `org_id` that can hold a row of the query, using only the catalogue:
/// retention class, day and time bounds, the session list, the observable index and the
/// per-segment bloom filters. No segment object is opened here.
pub(crate) fn plan_segments(
    conn: &Connection,
    org_id: &OrgId,
    shape: &QueryShape,
) -> Result<Vec<SegmentCandidate>, CodedError> {
    let observable_segments = shape
        .observable
        .as_ref()
        .map(|lookup| {
            observable_segments(
                conn,
                org_id,
                lookup.observable_type.as_deref(),
                &lookup.value,
            )
        })
        .transpose()?;
    let mut planned = Vec::new();
    for row in catalogue_rows(conn, org_id, shape.class)? {
        let segment_id = &row.candidate.segment_id;
        if shape
            .window
            .is_some_and(|window| !window.overlaps(row.min_observed_ms, row.max_observed_ms))
        {
            continue;
        }
        if observable_segments
            .as_ref()
            .is_some_and(|segments| !segments.contains(segment_id))
        {
            continue;
        }
        if let Some(session) = &shape.session {
            let sessions: Vec<String> =
                serde_json::from_str(&row.sessions_json).map_err(crate::flush::json_io_err)?;
            if !sessions.iter().any(|id| id == session) {
                continue;
            }
        }
        if !filters_allow(conn, org_id, segment_id, &shape.conditions)? {
            continue;
        }
        planned.push(row.candidate);
    }
    Ok(planned)
}

fn catalogue_rows(
    conn: &Connection,
    org_id: &OrgId,
    class: Option<RetentionClass>,
) -> Result<Vec<SegmentRow>, CodedError> {
    let mut stmt = conn
        .prepare(
            "SELECT segment_id, object_key, retention_class, day, row_count, size_bytes,
                    footer_len, root_session_ids_json, min_observed_ms, max_observed_ms
             FROM lake_segments
             WHERE organisation_id = ?1 AND logical_deleted_at_ms IS NULL
               AND (?2 IS NULL OR retention_class = ?2)
             ORDER BY day ASC, segment_id ASC",
        )
        .map_err(lake_sql_err)?;
    let raw = stmt
        .query_map(
            rusqlite::params![org_id.as_str(), class.map(RetentionClass::as_str)],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                ))
            },
        )
        .map_err(lake_sql_err)?;
    let mut rows = Vec::new();
    for item in raw {
        let (segment_id, object_key, class_name, day, rows_n, size, footer, sessions, min, max) =
            item.map_err(lake_sql_err)?;
        let class = RetentionClass::parse(&class_name).ok_or_else(|| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Invalid retention class `{class_name}` in lake_segments."),
                "Inspect lake_segments catalogue integrity.",
            )
        })?;
        let count = |value: i64| {
            u64::try_from(value).map_err(|_| {
                CodedError::new(
                    CODE_LAKE_IO,
                    "Negative size in lake_segments.",
                    "Inspect lake_segments catalogue integrity.",
                )
            })
        };
        rows.push(SegmentRow {
            candidate: SegmentCandidate {
                org_id: org_id.clone(),
                segment_id,
                object_key,
                class,
                day,
                row_count: count(rows_n)?,
                size_bytes: count(size)?,
                footer_len: count(footer)?,
            },
            sessions_json: sessions,
            min_observed_ms: min,
            max_observed_ms: max,
        });
    }
    Ok(rows)
}

fn observable_segments(
    conn: &Connection,
    org_id: &OrgId,
    observable_type: Option<&str>,
    value: &str,
) -> Result<BTreeSet<String>, CodedError> {
    let mut stmt = conn
        .prepare(
            "SELECT segment_id FROM lake_observables
             WHERE organisation_id = ?1 AND value = ?2 AND (?3 IS NULL OR observable_type = ?3)",
        )
        .map_err(lake_sql_err)?;
    let ids = stmt
        .query_map(
            rusqlite::params![org_id.as_str(), value, observable_type],
            |r| r.get::<_, String>(0),
        )
        .map_err(lake_sql_err)?;
    ids.collect::<Result<_, _>>().map_err(lake_sql_err)
}

/// Whether the bloom filters recorded for the segment leave room for every equality condition.
fn filters_allow(
    conn: &Connection,
    org_id: &OrgId,
    segment_id: &str,
    conditions: &[RowGroupCondition],
) -> Result<bool, CodedError> {
    let bloom_columns = LakeColumns::get()?.bloom_columns();
    for condition in conditions {
        let RowGroupCondition::TextEquals { column, value } = condition else {
            continue;
        };
        if !bloom_columns.contains(column) {
            continue;
        }
        let bitset: Option<Vec<u8>> = conn
            .query_row(
                "SELECT bitset FROM lake_segment_blooms
                 WHERE organisation_id = ?1 AND segment_id = ?2 AND column_name = ?3",
                rusqlite::params![org_id.as_str(), segment_id, column],
                |r| r.get(0),
            )
            .optional()
            .map_err(lake_sql_err)?;
        if bitset.is_some_and(|bits| !Sbbf::new(&bits).check(value.as_bytes())) {
            return Ok(false);
        }
    }
    Ok(true)
}
