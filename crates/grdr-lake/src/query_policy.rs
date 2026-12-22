// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{CODE_LAKE_INVALID_QUERY, LakeQueryIr, parse_hunt_sql};

use crate::query_shape::CONTENT_PREFIX;

/// Rejects a query that reads content without being allowed to.
pub(crate) fn validate_query_content_policy(query: &LakeQueryIr) -> Result<(), CodedError> {
    let deny = |field: &str| {
        CodedError::new(
            CODE_LAKE_INVALID_QUERY,
            format!("Query accesses content field `{field}` without content authorization."),
            "Set include_content = true or remove `content.*` fields from the query.",
        )
    };
    let is_content = |field: &str| field.to_ascii_lowercase().starts_with(CONTENT_PREFIX);
    match query {
        LakeQueryIr::Scan {
            predicates,
            projection,
            include_content: false,
            ..
        } => {
            if let Some(col) = projection.iter().find(|c| is_content(c)) {
                return Err(deny(col));
            }
            if let Some(pred) = predicates.iter().find(|p| is_content(&p.field)) {
                return Err(deny(&pred.field));
            }
        }
        LakeQueryIr::Aggregate {
            group_by,
            aggregations,
            predicates,
            ..
        } => {
            if let Some(col) = group_by.iter().find(|c| is_content(c)) {
                return Err(deny(col));
            }
            if let Some(pred) = predicates.iter().find(|p| is_content(&p.field)) {
                return Err(deny(&pred.field));
            }
            if let Some(field) = aggregations
                .iter()
                .filter_map(|a| a.field.as_deref())
                .find(|f| is_content(f))
            {
                return Err(deny(field));
            }
        }
        LakeQueryIr::Hunt {
            sql_select,
            include_content,
            ..
        } => {
            parse_hunt_sql(sql_select, *include_content)?;
        }
        _ => {}
    }
    Ok(())
}
