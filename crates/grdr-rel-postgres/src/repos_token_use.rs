// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use rusqlite::OptionalExtension;

use grdr_model::CodedError;
use grdr_ports::{
    OrgId, SingleCtx, TOKEN_USE_SQLITE_ACTIVE_SQL, TOKEN_USE_SQLITE_CONSUME_SQL,
    TOKEN_USE_SQLITE_PRUNE_SQL, TOKEN_USE_SQLITE_RELEASE_SQL, TOKEN_USE_SQLITE_REVOKE_SQL,
    TenantCtx, TokenConsumeOutcome, TokenRevocationQuery, TokenUseKind, TokenUseRepo,
    is_token_revoked_by_reads, validate_token_revocation_query, validate_token_revocations,
    validate_token_use_consume, validate_token_use_jti,
};

use crate::config::CODE_PG_CODEC;
use crate::dialect::{PostgresSqlRegistry, PostgresStatementId};
use crate::store::{PostgresRelationalStore, StoreBackend, pg_sql_err};
use crate::wire::WireStatement;

impl TokenUseRepo for PostgresRelationalStore {
    fn consume_token_use(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        expires_at_secs: i64,
        now_secs: i64,
    ) -> Result<TokenConsumeOutcome, CodedError> {
        validate_token_use_consume(jti, expires_at_secs, now_secs)?;
        let rls = self.token_use_write_guards(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            let org = ctx.organisation_id().as_str();
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::ConsumeTokenUse),
                params: vec![
                    Some(org.to_string()),
                    Some(kind.as_str().to_string()),
                    Some(jti.to_string()),
                    Some(expires_at_secs.to_string()),
                    Some(now_secs.to_string()),
                ],
            }];
            let res = self.execute_wire_statements(&rls, &stmts)?;
            if res.first().is_some_and(|rows| !rows.is_empty()) {
                return Ok(TokenConsumeOutcome::Accepted);
            }
            return Ok(TokenConsumeOutcome::AlreadyUsed);
        }

        let conn = self.lock_offline()?;
        let rows = conn
            .execute(
                TOKEN_USE_SQLITE_CONSUME_SQL,
                rusqlite::params![
                    ctx.organisation_id().as_str(),
                    kind.as_str(),
                    jti,
                    expires_at_secs,
                    now_secs,
                ],
            )
            .map_err(pg_sql_err)?;
        if rows == 0 {
            Ok(TokenConsumeOutcome::AlreadyUsed)
        } else {
            Ok(TokenConsumeOutcome::Accepted)
        }
    }

    fn release_token_use(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        expires_at_secs: i64,
    ) -> Result<bool, CodedError> {
        validate_token_use_jti(jti)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            let rls = self.token_use_write_guards(ctx)?;
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::ReleaseTokenUse),
                params: vec![
                    Some(ctx.organisation_id().as_str().to_string()),
                    Some(kind.as_str().to_string()),
                    Some(jti.to_string()),
                    Some(expires_at_secs.to_string()),
                ],
            }];
            let res = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(res.first().is_some_and(|rows| !rows.is_empty()));
        }

        let conn = self.lock_offline()?;
        let rows = conn
            .execute(
                TOKEN_USE_SQLITE_RELEASE_SQL,
                rusqlite::params![
                    ctx.organisation_id().as_str(),
                    kind.as_str(),
                    jti,
                    expires_at_secs,
                ],
            )
            .map_err(pg_sql_err)?;
        Ok(rows > 0)
    }

    fn record_token_revocations(
        &self,
        ctx: &SingleCtx,
        revocations: &[(TokenUseKind, &str, i64)],
    ) -> Result<(), CodedError> {
        validate_token_revocations(revocations)?;
        if revocations.is_empty() {
            return Ok(());
        }
        let rls = self.token_use_write_guards(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            let org = ctx.organisation_id().as_str();
            let stmts: Vec<WireStatement> = revocations
                .iter()
                .map(|&(kind, jti, expires_at_secs)| WireStatement {
                    sql: PostgresSqlRegistry::sql_for(PostgresStatementId::RecordTokenRevocation),
                    params: vec![
                        Some(org.to_string()),
                        Some(kind.as_str().to_string()),
                        Some(jti.to_string()),
                        Some(expires_at_secs.to_string()),
                    ],
                })
                .collect();
            let _ = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(());
        }

        let mut conn = self.lock_offline()?;
        let tx = conn.transaction().map_err(pg_sql_err)?;
        {
            let mut stmt = tx
                .prepare(TOKEN_USE_SQLITE_REVOKE_SQL)
                .map_err(pg_sql_err)?;
            for &(kind, jti, expires_at_secs) in revocations {
                stmt.execute(rusqlite::params![
                    ctx.organisation_id().as_str(),
                    kind.as_str(),
                    jti,
                    expires_at_secs,
                ])
                .map_err(pg_sql_err)?;
            }
        }
        tx.commit().map_err(pg_sql_err)?;
        Ok(())
    }

    fn is_token_revoked(
        &self,
        ctx: &SingleCtx,
        query: &TokenRevocationQuery<'_>,
    ) -> Result<bool, CodedError> {
        if !matches!(self.backend, StoreBackend::WireTcp) {
            return is_token_revoked_by_reads(self, ctx, query);
        }
        validate_token_revocation_query(query)?;
        if query.jti.is_none() && query.target_keys.is_empty() {
            return Ok(false);
        }
        let read_ctx = TenantCtx::Single(ctx.clone());
        let mut rls = self.rls_guard_sql_for_read(&read_ctx)?;
        rls.extend(self.token_use_timeout_guard());
        let stmts = [WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::CheckTokenRevoked),
            params: vec![
                Some(ctx.organisation_id().as_str().to_string()),
                query.jti.map(str::to_string),
                Some(query.now_secs.to_string()),
                Some(query.target_keys.join("\x1f")),
                Some(query.target_floor_secs.to_string()),
            ],
        }];
        let res = self.execute_wire_statements(&rls, &stmts)?;
        Ok(res.first().is_some_and(|rows| !rows.is_empty()))
    }

    fn is_token_use_active(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        now_secs: i64,
    ) -> Result<bool, CodedError> {
        validate_token_use_jti(jti)?;
        let read_ctx = TenantCtx::Single(ctx.clone());
        let mut rls = self.rls_guard_sql_for_read(&read_ctx)?;
        rls.extend(self.token_use_timeout_guard());
        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::CheckTokenUseActive),
                params: vec![
                    Some(ctx.organisation_id().as_str().to_string()),
                    Some(kind.as_str().to_string()),
                    Some(jti.to_string()),
                    Some(now_secs.to_string()),
                ],
            }];
            let res = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(res.first().is_some_and(|rows| !rows.is_empty()));
        }

        let conn = self.lock_offline()?;
        let hit: Option<i64> = conn
            .query_row(
                TOKEN_USE_SQLITE_ACTIVE_SQL,
                rusqlite::params![ctx.organisation_id().as_str(), kind.as_str(), jti, now_secs],
                |row| row.get(0),
            )
            .optional()
            .map_err(pg_sql_err)?;
        Ok(hit.is_some())
    }

    fn prune_expired_token_uses(&self, now_secs: i64) -> Result<u64, CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_prune_expired_token_uses(self, now_secs);
        }

        let conn = self.lock_offline()?;
        let deleted = conn
            .execute(TOKEN_USE_SQLITE_PRUNE_SQL, rusqlite::params![now_secs])
            .map_err(pg_sql_err)?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }
}

impl PostgresRelationalStore {
    fn token_use_write_guards(&self, ctx: &SingleCtx) -> Result<Vec<String>, CodedError> {
        let mut guards = self.rls_guard_sql_for_write(ctx)?;
        guards.extend(self.token_use_timeout_guard());
        Ok(guards)
    }

    fn token_use_timeout_guard(&self) -> Option<String> {
        self.config
            .token_use_statement_timeout_ms
            .map(|ms| format!("SET LOCAL statement_timeout = {ms}"))
    }
}

fn wire_prune_expired_token_uses(
    store: &PostgresRelationalStore,
    now_secs: i64,
) -> Result<u64, CodedError> {
    let list_stmt = [WireStatement {
        sql: PostgresSqlRegistry::sql_for(PostgresStatementId::ListTokenUseOrgs),
        params: Vec::new(),
    }];
    let res = store.execute_wire_statements(&[], &list_stmt)?;
    let rows = res.into_iter().next().unwrap_or_default();
    let mut deleted_total: u64 = 0;
    let mut first_err: Option<CodedError> = None;

    for cols in rows {
        let Some(org_raw) = cols.into_iter().next().flatten() else {
            first_err.get_or_insert_with(|| {
                CodedError::new(
                    CODE_PG_CODEC,
                    "token_use_schedule query returned NULL organisation_id.",
                    "Inspect token_use_schedule integrity before re-running expiry pruning.",
                )
            });
            continue;
        };
        let ctx = match OrgId::new(&org_raw).map(SingleCtx::new) {
            Ok(c) => c,
            Err(err) => {
                first_err.get_or_insert(err);
                continue;
            }
        };
        match prune_single_org_wire(store, &ctx, now_secs) {
            Ok(count) => deleted_total = deleted_total.saturating_add(count),
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }

    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(deleted_total)
}

fn prune_single_org_wire(
    store: &PostgresRelationalStore,
    ctx: &SingleCtx,
    now_secs: i64,
) -> Result<u64, CodedError> {
    let rls = store.rls_guard_sql_for_write(ctx)?;
    let prune_stmts = [
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::PruneTokenUseByOrg),
            params: vec![
                Some(ctx.organisation_id().as_str().to_string()),
                Some(now_secs.to_string()),
            ],
        },
        WireStatement {
            sql: PostgresSqlRegistry::sql_for(PostgresStatementId::CleanupTokenUseSchedule),
            params: vec![Some(ctx.organisation_id().as_str().to_string())],
        },
    ];
    let pruned = store.execute_wire_statements(&rls, &prune_stmts)?;
    let raw_count = pruned
        .first()
        .and_then(|rows| rows.first())
        .and_then(|cols| cols.first())
        .and_then(|v| v.as_deref())
        .ok_or_else(|| {
            CodedError::new(
                CODE_PG_CODEC,
                "token_use_ledger prune query did not return a count row.",
                "Verify PruneTokenUseByOrg returns count(*)::bigint.",
            )
        })?;
    raw_count.parse::<u64>().map_err(|_| {
        CodedError::new(
            CODE_PG_CODEC,
            "token_use_ledger prune query returned invalid count.",
            "Verify PruneTokenUseByOrg returns a non-negative integer.",
        )
    })
}
