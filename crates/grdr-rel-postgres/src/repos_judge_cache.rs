// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use rusqlite::OptionalExtension;

use grdr_model::CodedError;
use grdr_ports::{
    JudgeCacheClaim, JudgeCacheKey, JudgeCacheLookup, JudgeCacheStatus, JudgeVerdict,
    JudgeVerdictCacheRepo, RawJudgeCacheRow, SQLITE_JUDGE_CACHE_CLAIM_SQL,
    SQLITE_JUDGE_CACHE_COUNT_SQL, SQLITE_JUDGE_CACHE_EVICT_SQL, SQLITE_JUDGE_CACHE_GET_SQL,
    SQLITE_JUDGE_CACHE_RELEASE_PENDING_SQL, SQLITE_JUDGE_CACHE_STORE_SQL,
    SQLITE_JUDGE_CACHE_TOUCH_SQL, SingleCtx, decode_cache_entry, default_judge_expired_before_ms,
    validate_judge_cache_key, validate_judge_cache_max_entries, validate_judge_pending_lease_ms,
    validate_judge_reason_code, validate_storable_judge_verdict,
};

use crate::config::CODE_PG_CODEC;
use crate::dialect::{PostgresSqlRegistry, PostgresStatementId};
use crate::repos_judge_cache_wire::{
    key_params, wire_claim_pending, wire_get_verdict, wire_store_verdict,
};
use crate::store::{PostgresRelationalStore, StoreBackend, pg_sql_err};
use crate::wire::WireStatement;

impl JudgeVerdictCacheRepo for PostgresRelationalStore {
    fn get_verdict(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        now_ms: i64,
    ) -> Result<JudgeCacheLookup, CodedError> {
        validate_judge_cache_key(ctx, key)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_get_verdict(self, ctx, key, now_ms);
        }
        let mut conn = self.lock_offline()?;
        let tx = conn.transaction().map_err(pg_sql_err)?;
        let Some(entry) = read_sqlite_entry(&tx, key)? else {
            return Ok(JudgeCacheLookup::Miss);
        };
        if matches!(entry.status, JudgeCacheStatus::Pending { .. }) {
            return Ok(JudgeCacheLookup::Pending);
        }
        touch_sqlite_entry(&tx, key, now_ms)?;
        tx.commit().map_err(pg_sql_err)?;
        let mut updated = entry;
        updated.last_used_at_ms = updated.last_used_at_ms.max(now_ms);
        Ok(JudgeCacheLookup::Hit(updated))
    }

    fn claim_pending(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        now_ms: i64,
        pending_lease_ms: i64,
        max_entries: usize,
    ) -> Result<JudgeCacheClaim, CodedError> {
        validate_judge_cache_key(ctx, key)?;
        validate_judge_pending_lease_ms(pending_lease_ms)?;
        let cap = validate_judge_cache_max_entries(max_entries)?;
        let expired_before_ms = now_ms.saturating_sub(pending_lease_ms);
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_claim_pending(self, ctx, key, now_ms, expired_before_ms, cap);
        }
        let mut conn = self.lock_offline()?;
        let tx = conn.transaction().map_err(pg_sql_err)?;
        if let Some(entry) = read_sqlite_entry(&tx, key)? {
            return match entry.status {
                JudgeCacheStatus::Pending { started_at_ms }
                    if started_at_ms <= expired_before_ms =>
                {
                    if exec_sqlite_claim(&tx, key, now_ms, expired_before_ms)? > 0 {
                        tx.commit().map_err(pg_sql_err)?;
                        return Ok(JudgeCacheClaim::Acquired);
                    }
                    fallback_after_zero_claim(&tx, key, now_ms)
                }
                JudgeCacheStatus::Pending { .. } => Ok(JudgeCacheClaim::AlreadyPending),
                JudgeCacheStatus::Resolved { .. } => {
                    touch_sqlite_entry(&tx, key, now_ms)?;
                    tx.commit().map_err(pg_sql_err)?;
                    let mut updated = entry;
                    updated.last_used_at_ms = updated.last_used_at_ms.max(now_ms);
                    Ok(JudgeCacheClaim::Hit(updated))
                }
            };
        }
        tx.execute(
            SQLITE_JUDGE_CACHE_EVICT_SQL,
            rusqlite::params![
                key.org_id.as_str(),
                expired_before_ms,
                cap.saturating_sub(1)
            ],
        )
        .map_err(pg_sql_err)?;
        let count: i64 = tx
            .query_row(
                SQLITE_JUDGE_CACHE_COUNT_SQL,
                rusqlite::params![key.org_id.as_str()],
                |row| row.get(0),
            )
            .map_err(pg_sql_err)?;
        if count >= cap {
            return Ok(JudgeCacheClaim::AlreadyPending);
        }
        if exec_sqlite_claim(&tx, key, now_ms, expired_before_ms)? > 0 {
            tx.commit().map_err(pg_sql_err)?;
            return Ok(JudgeCacheClaim::Acquired);
        }
        fallback_after_zero_claim(&tx, key, now_ms)
    }

    fn store_verdict(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        verdict: &JudgeVerdict,
        reason_code: &str,
        now_ms: i64,
        max_entries: usize,
    ) -> Result<(), CodedError> {
        validate_judge_cache_key(ctx, key)?;
        validate_judge_reason_code(reason_code)?;
        validate_storable_judge_verdict(verdict)?;
        let cap = validate_judge_cache_max_entries(max_entries)?;
        let expired_before_ms = default_judge_expired_before_ms(now_ms)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_store_verdict(
                self,
                ctx,
                key,
                verdict,
                reason_code,
                now_ms,
                expired_before_ms,
                cap,
            );
        }
        let mut conn = self.lock_offline()?;
        let tx = conn.transaction().map_err(pg_sql_err)?;
        tx.execute(
            SQLITE_JUDGE_CACHE_STORE_SQL,
            rusqlite::params![
                key.org_id.as_str(),
                key.purpose.as_str(),
                key.content_digest,
                key.prompt_pack_version,
                key.model_id,
                verdict.as_db_str(),
                verdict.cause().map(|c| c.as_str()),
                reason_code,
                now_ms,
            ],
        )
        .map_err(pg_sql_err)?;
        tx.execute(
            SQLITE_JUDGE_CACHE_EVICT_SQL,
            rusqlite::params![key.org_id.as_str(), expired_before_ms, cap],
        )
        .map_err(pg_sql_err)?;
        tx.commit().map_err(pg_sql_err)?;
        Ok(())
    }

    fn release_pending(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        started_at_ms: i64,
    ) -> Result<bool, CodedError> {
        validate_judge_cache_key(ctx, key)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            let rls = self.rls_guard_sql_for_write(ctx)?;
            let mut params = key_params(key);
            params.push(Some(started_at_ms.to_string()));
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::ReleasePendingJudgeVerdict),
                params,
            }];
            let res = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(res.first().is_some_and(|rows| !rows.is_empty()));
        }
        let conn = self.lock_offline()?;
        let deleted = conn
            .execute(
                SQLITE_JUDGE_CACHE_RELEASE_PENDING_SQL,
                rusqlite::params![
                    key.org_id.as_str(),
                    key.purpose.as_str(),
                    key.content_digest,
                    key.prompt_pack_version,
                    key.model_id,
                    started_at_ms,
                ],
            )
            .map_err(pg_sql_err)?;
        Ok(deleted > 0)
    }

    fn count_entries(&self, ctx: &SingleCtx) -> Result<usize, CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            let rls = self.rls_guard_sql_for_write(ctx)?;
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::CountJudgeVerdicts),
                params: vec![Some(ctx.organisation_id().as_str().to_owned())],
            }];
            let res = self.execute_wire_statements(&rls, &stmts)?;
            let raw = res
                .first()
                .and_then(|rows| rows.first())
                .and_then(|cols| cols.first())
                .and_then(Option::as_deref)
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_PG_CODEC,
                        "judge_verdict_cache count query returned no row.",
                        "Verify CountJudgeVerdicts returns count(*)::bigint::text.",
                    )
                })?;
            return raw.parse::<usize>().map_err(|_| {
                CodedError::new(
                    CODE_PG_CODEC,
                    "judge_verdict_cache count query returned an invalid integer.",
                    "Inspect judge_verdict_cache count output.",
                )
            });
        }
        let conn = self.lock_offline()?;
        let count: i64 = conn
            .query_row(
                SQLITE_JUDGE_CACHE_COUNT_SQL,
                rusqlite::params![ctx.organisation_id().as_str()],
                |row| row.get(0),
            )
            .map_err(pg_sql_err)?;
        Ok(usize::try_from(count).unwrap_or(0))
    }
}

fn read_sqlite_entry(
    tx: &rusqlite::Transaction<'_>,
    key: &JudgeCacheKey,
) -> Result<Option<grdr_ports::JudgeCacheEntry>, CodedError> {
    let row = tx
        .query_row(
            SQLITE_JUDGE_CACHE_GET_SQL,
            rusqlite::params![
                key.org_id.as_str(),
                key.purpose.as_str(),
                key.content_digest,
                key.prompt_pack_version,
                key.model_id,
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()
        .map_err(pg_sql_err)?;
    let Some((status, verdict, cause, reason, started, recorded, last_used)) = row else {
        return Ok(None);
    };
    decode_cache_entry(
        key,
        RawJudgeCacheRow {
            status: &status,
            verdict: verdict.as_deref(),
            cause: cause.as_deref(),
            reason_code: &reason,
            started_at_ms: started,
            recorded_at_ms: recorded,
            last_used_at_ms: last_used,
        },
    )
    .map(Some)
}

fn fallback_after_zero_claim(
    tx: &rusqlite::Transaction<'_>,
    key: &JudgeCacheKey,
    now_ms: i64,
) -> Result<JudgeCacheClaim, CodedError> {
    let Some(entry) = read_sqlite_entry(tx, key)? else {
        return Ok(JudgeCacheClaim::AlreadyPending);
    };
    match entry.status {
        JudgeCacheStatus::Pending { .. } => Ok(JudgeCacheClaim::AlreadyPending),
        JudgeCacheStatus::Resolved { .. } => {
            touch_sqlite_entry(tx, key, now_ms)?;
            let mut updated = entry;
            updated.last_used_at_ms = updated.last_used_at_ms.max(now_ms);
            Ok(JudgeCacheClaim::Hit(updated))
        }
    }
}

fn exec_sqlite_claim(
    tx: &rusqlite::Transaction<'_>,
    key: &JudgeCacheKey,
    now_ms: i64,
    expired_before_ms: i64,
) -> Result<usize, CodedError> {
    tx.execute(
        SQLITE_JUDGE_CACHE_CLAIM_SQL,
        rusqlite::params![
            key.org_id.as_str(),
            key.purpose.as_str(),
            key.content_digest,
            key.prompt_pack_version,
            key.model_id,
            now_ms,
            expired_before_ms,
        ],
    )
    .map_err(pg_sql_err)
}

fn touch_sqlite_entry(
    tx: &rusqlite::Transaction<'_>,
    key: &JudgeCacheKey,
    now_ms: i64,
) -> Result<(), CodedError> {
    tx.execute(
        SQLITE_JUDGE_CACHE_TOUCH_SQL,
        rusqlite::params![
            key.org_id.as_str(),
            key.purpose.as_str(),
            key.content_digest,
            key.prompt_pack_version,
            key.model_id,
            now_ms,
        ],
    )
    .map_err(pg_sql_err)?;
    Ok(())
}
