// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{
    JudgeCacheClaim, JudgeCacheEntry, JudgeCacheKey, JudgeCacheLookup, JudgeCacheStatus,
    JudgeVerdict, RawJudgeCacheRow, SingleCtx, decode_cache_entry,
};

use crate::config::{CODE_PG_CODEC, CODE_PG_IO};
use crate::dialect::{PostgresSqlRegistry, PostgresStatementId};
use crate::store::PostgresRelationalStore;
use crate::wire::WireStatement;

pub(crate) fn wire_get_verdict(
    store: &PostgresRelationalStore,
    ctx: &SingleCtx,
    key: &JudgeCacheKey,
    now_ms: i64,
) -> Result<JudgeCacheLookup, CodedError> {
    let rls = store.rls_guard_sql_for_write(ctx)?;
    let mut touch = key_params(key);
    touch.push(Some(now_ms.to_string()));
    let stmts = [
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::TouchJudgeVerdict),
            params: touch,
        },
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::GetJudgeVerdict),
            params: key_params(key),
        },
    ];
    let res = store.execute_wire_statements(&rls, &stmts)?;
    let Some(cols) = res.get(1).and_then(|rows| rows.first()) else {
        return Ok(JudgeCacheLookup::Miss);
    };
    let entry = decode_pg_row(key, cols)?;
    if matches!(entry.status, JudgeCacheStatus::Pending { .. }) {
        return Ok(JudgeCacheLookup::Pending);
    }
    Ok(JudgeCacheLookup::Hit(entry))
}

pub(crate) fn wire_claim_pending(
    store: &PostgresRelationalStore,
    ctx: &SingleCtx,
    key: &JudgeCacheKey,
    now_ms: i64,
    expired_before_ms: i64,
    cap: i64,
) -> Result<JudgeCacheClaim, CodedError> {
    let rls = store.rls_guard_sql_for_write(ctx)?;
    let evict_params = vec![
        Some(key.org_id.as_str().to_owned()),
        Some(expired_before_ms.to_string()),
        Some(cap.saturating_sub(1).to_string()),
        Some(key.purpose.as_str().to_owned()),
        Some(key.content_digest.clone()),
        Some(key.prompt_pack_version.clone()),
        Some(key.model_id.clone()),
    ];
    let mut claim_params = key_params(key);
    claim_params.push(Some(now_ms.to_string()));
    claim_params.push(Some(expired_before_ms.to_string()));
    claim_params.push(Some(cap.to_string()));
    let mut touch_params = key_params(key);
    touch_params.push(Some(now_ms.to_string()));
    let stmts = [
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::EvictJudgeVerdicts),
            params: evict_params,
        },
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::ClaimJudgeVerdict),
            params: claim_params,
        },
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::TouchJudgeVerdict),
            params: touch_params,
        },
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::GetJudgeVerdict),
            params: key_params(key),
        },
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::CountJudgeVerdicts),
            params: vec![Some(key.org_id.as_str().to_owned())],
        },
    ];
    let res = store.execute_wire_statements(&rls, &stmts)?;
    if res.get(1).is_some_and(|rows| !rows.is_empty()) {
        return Ok(JudgeCacheClaim::Acquired);
    }
    if let Some(cols) = res.get(3).and_then(|rows| rows.first()) {
        let entry = decode_pg_row(key, cols)?;
        return Ok(match entry.status {
            JudgeCacheStatus::Pending { .. } => JudgeCacheClaim::AlreadyPending,
            JudgeCacheStatus::Resolved { .. } => JudgeCacheClaim::Hit(entry),
        });
    }
    let count = res
        .get(4)
        .and_then(|rows| rows.first())
        .and_then(|cols| cols.first())
        .and_then(Option::as_deref)
        .and_then(|raw| raw.parse::<i64>().ok())
        .ok_or_else(|| pg_codec_err("count"))?;
    if count >= cap {
        return Ok(JudgeCacheClaim::AlreadyPending);
    }
    Err(CodedError::new(
        CODE_PG_IO,
        "judge_verdict_cache claim did not acquire, hit, or saturate capacity.",
        "Retry the judge verdict cache claim.",
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn wire_store_verdict(
    store: &PostgresRelationalStore,
    ctx: &SingleCtx,
    key: &JudgeCacheKey,
    verdict: &JudgeVerdict,
    reason_code: &str,
    now_ms: i64,
    expired_before_ms: i64,
    cap: i64,
) -> Result<(), CodedError> {
    let rls = store.rls_guard_sql_for_write(ctx)?;
    let mut store_params = key_params(key);
    store_params.push(Some(verdict.as_db_str().to_owned()));
    store_params.push(verdict.cause().map(|c| c.as_str().to_owned()));
    store_params.push(Some(reason_code.to_owned()));
    store_params.push(Some(now_ms.to_string()));
    let stmts = [
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::StoreJudgeVerdict),
            params: store_params,
        },
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::EvictJudgeVerdicts),
            params: vec![
                Some(key.org_id.as_str().to_owned()),
                Some(expired_before_ms.to_string()),
                Some(cap.to_string()),
                None,
                None,
                None,
                None,
            ],
        },
    ];
    let _ = store.execute_wire_statements(&rls, &stmts)?;
    Ok(())
}

pub(crate) fn key_params(key: &JudgeCacheKey) -> Vec<Option<String>> {
    vec![
        Some(key.org_id.as_str().to_owned()),
        Some(key.purpose.as_str().to_owned()),
        Some(key.content_digest.clone()),
        Some(key.prompt_pack_version.clone()),
        Some(key.model_id.clone()),
    ]
}

fn decode_pg_row(
    key: &JudgeCacheKey,
    cols: &[Option<String>],
) -> Result<JudgeCacheEntry, CodedError> {
    let status = cols.first().and_then(Option::as_deref).unwrap_or_default();
    let verdict = cols.get(1).and_then(Option::as_deref);
    let cause = cols.get(2).and_then(Option::as_deref);
    let reason = cols.get(3).and_then(Option::as_deref).unwrap_or_default();
    let started = parse_pg_i64(cols.get(4).and_then(Option::as_deref), "started_at_ms")?;
    let recorded = cols
        .get(5)
        .and_then(Option::as_deref)
        .map(|raw| {
            raw.parse::<i64>()
                .map_err(|_| pg_codec_err("recorded_at_ms"))
        })
        .transpose()?;
    let last_used = parse_pg_i64(cols.get(6).and_then(Option::as_deref), "last_used_at_ms")?;
    decode_cache_entry(
        key,
        RawJudgeCacheRow {
            status,
            verdict,
            cause,
            reason_code: reason,
            started_at_ms: started,
            recorded_at_ms: recorded,
            last_used_at_ms: last_used,
        },
    )
}

fn parse_pg_i64(raw: Option<&str>, field: &str) -> Result<i64, CodedError> {
    raw.ok_or_else(|| pg_codec_err(field))?
        .parse::<i64>()
        .map_err(|_| pg_codec_err(field))
}

fn pg_codec_err(field: &str) -> CodedError {
    CodedError::new(
        CODE_PG_CODEC,
        format!("Invalid judge_verdict_cache column `{field}`."),
        "Inspect judge_verdict_cache row integrity.",
    )
}
