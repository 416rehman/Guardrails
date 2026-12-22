// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use arrow::array::{Array, BooleanArray, StringArray};
use arrow::compute::cast;
use arrow::datatypes::DataType;
use arrow::record_batch::RecordBatch;

use grdr_model::CodedError;
use grdr_ports::{LakeQueryRow, LakeRecord, OrgId, RetentionClass, TenantCtx};

use crate::errors::{arrow_err, segment_err};
use crate::lake_columns::LakeColumns;
use crate::query_content::ContentOpener;
use crate::query_shape::{
    COL_CONTENT_SHREDDED, COL_ORGANISATION, ContentMode, PlanSpec, QueryShape, RowOrder,
};
use crate::record_batch::batch_to_records;

/// Rows of an answer and the cursor of the next page, when the query pages.
pub(crate) struct AnswerRows {
    pub(crate) rows: Vec<LakeQueryRow>,
    pub(crate) next_cursor: Option<String>,
}

pub(crate) fn answer_rows(
    batches: &[RecordBatch],
    shape: &QueryShape,
    ctx: &TenantCtx,
    opener: Option<&ContentOpener<'_>>,
) -> Result<AnswerRows, CodedError> {
    let orgs: BTreeMap<&str, &OrgId> = ctx
        .organisation_ids()
        .into_iter()
        .map(|org| (org.as_str(), org))
        .collect();
    match &shape.plan {
        PlanSpec::Aggregate { group_by, items } => {
            let class = shape.class;
            let names: Vec<&str> = group_by
                .iter()
                .map(|(alias, _)| alias.as_str())
                .chain(items.iter().map(|item| item.alias.as_str()))
                .collect();
            Ok(AnswerRows {
                rows: aggregate_rows(batches, &names, class, &orgs)?,
                next_cursor: None,
            })
        }
        PlanSpec::Rows {
            order,
            skip,
            fetch,
            projection,
        } => {
            let mut rows = record_rows(batches, shape, projection, &orgs, opener)?;
            let mut next_cursor = None;
            if *order == RowOrder::Export {
                let page = fetch.saturating_sub(1);
                if rows.len() > page {
                    rows.truncate(page);
                    next_cursor = Some(skip.saturating_add(page).to_string());
                }
            }
            Ok(AnswerRows { rows, next_cursor })
        }
    }
}

fn record_rows(
    batches: &[RecordBatch],
    shape: &QueryShape,
    projection: &[String],
    orgs: &BTreeMap<&str, &OrgId>,
    opener: Option<&ContentOpener<'_>>,
) -> Result<Vec<LakeQueryRow>, CodedError> {
    let columns = LakeColumns::get()?;
    let include_content = shape.wants_content();
    let mut rows = Vec::new();
    for batch in batches {
        let mut records = batch_to_records(columns, batch)?;
        let batch_orgs = text_column(batch, COL_ORGANISATION)?;
        let owners = (0..batch.num_rows())
            .map(|row| {
                orgs.get(batch_orgs.value(row)).copied().ok_or_else(|| {
                    segment_err("row from an organisation outside the query context")
                })
            })
            .collect::<Result<Vec<&OrgId>, _>>()?;
        let shredded = match shape.content {
            ContentMode::Absent => vec![false; records.len()],
            ContentMode::Eager => shredded_flags(batch)?,
            ContentMode::Deferred => {
                let opener = opener.ok_or_else(|| segment_err("content without a key source"))?;
                open_each(opener, &owners, &mut records)?
            }
        };
        for ((rec, org), shredded) in records.iter().zip(owners).zip(shredded) {
            rows.push(record_to_row(
                org,
                rec,
                projection,
                include_content,
                shredded,
            ));
        }
    }
    Ok(rows)
}

fn open_each(
    opener: &ContentOpener<'_>,
    owners: &[&OrgId],
    records: &mut [LakeRecord],
) -> Result<Vec<bool>, CodedError> {
    opener.prime(
        owners
            .iter()
            .copied()
            .zip(records.iter().map(|rec| rec.root_session_id.as_str())),
    )?;
    owners
        .iter()
        .copied()
        .zip(records.iter_mut())
        .map(|(org, rec)| opener.open_one(org, rec))
        .collect()
}

fn shredded_flags(batch: &RecordBatch) -> Result<Vec<bool>, CodedError> {
    let flags = batch
        .column_by_name(COL_CONTENT_SHREDDED)
        .and_then(|a| a.as_any().downcast_ref::<BooleanArray>())
        .ok_or_else(|| segment_err("content flags were not carried"))?;
    Ok((0..flags.len()).map(|row| flags.value(row)).collect())
}

fn aggregate_rows(
    batches: &[RecordBatch],
    names: &[&str],
    class: Option<RetentionClass>,
    orgs: &BTreeMap<&str, &OrgId>,
) -> Result<Vec<LakeQueryRow>, CodedError> {
    let mut rows = Vec::new();
    for batch in batches {
        let batch_orgs = text_column(batch, COL_ORGANISATION)?;
        let values = names
            .iter()
            .map(|name| text_column(batch, name).map(|array| (*name, array)))
            .collect::<Result<Vec<_>, _>>()?;
        for row in 0..batch.num_rows() {
            let org = orgs
                .get(batch_orgs.value(row))
                .copied()
                .ok_or_else(|| segment_err("row from an organisation outside the query context"))?;
            rows.push(LakeQueryRow {
                organisation_id: org.clone(),
                event_id: None,
                retention_class: class,
                root_session_id: None,
                observed_time_ms: None,
                columns: values
                    .iter()
                    .map(|(name, array)| ((*name).to_string(), array.value(row).to_string()))
                    .collect(),
                content_redacted: false,
            });
        }
    }
    Ok(rows)
}

fn text_column(batch: &RecordBatch, name: &str) -> Result<StringArray, CodedError> {
    let array = batch
        .column_by_name(name)
        .ok_or_else(|| segment_err(format!("result column `{name}` is missing")))?;
    cast(array, &DataType::Utf8)
        .map_err(arrow_err)?
        .as_any()
        .downcast_ref::<StringArray>()
        .cloned()
        .ok_or_else(|| segment_err(format!("result column `{name}` is not text")))
}

pub(crate) fn record_to_row(
    org: &OrgId,
    rec: &LakeRecord,
    projection: &[String],
    include_content: bool,
    shredded: bool,
) -> LakeQueryRow {
    let mut cols = BTreeMap::new();
    for (k, v) in &rec.fields {
        cols.insert(k.clone(), v.clone());
    }
    cols.insert("event_id".into(), rec.event_id.clone());
    cols.insert("device_id".into(), rec.device_id.clone());
    cols.insert("category".into(), rec.category.clone());
    cols.insert("session_id".into(), rec.session_id.clone());
    cols.insert("root_session_id".into(), rec.root_session_id.clone());
    cols.insert("lane".into(), rec.lane.clone());
    cols.insert("seq".into(), rec.seq.to_string());
    let mut content_redacted = false;
    if include_content {
        if shredded {
            content_redacted = true;
        } else {
            for (k, v) in &rec.content_fields {
                cols.insert(format!("content.{k}"), v.clone());
            }
        }
    }
    if !projection.is_empty() {
        cols.retain(|k, _| projection.contains(k));
    }
    LakeQueryRow {
        organisation_id: org.clone(),
        event_id: Some(rec.event_id.clone()),
        retention_class: Some(rec.retention_class),
        root_session_id: Some(rec.root_session_id.clone()),
        observed_time_ms: Some(rec.observed_time_ms),
        columns: cols,
        content_redacted,
    }
}
