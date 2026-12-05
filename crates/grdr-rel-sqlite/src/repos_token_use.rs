// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use rusqlite::OptionalExtension;

use grdr_model::CodedError;
use grdr_ports::{
    SingleCtx, TOKEN_USE_SQLITE_ACTIVE_SQL, TOKEN_USE_SQLITE_CONSUME_SQL,
    TOKEN_USE_SQLITE_PRUNE_SQL, TOKEN_USE_SQLITE_RELEASE_SQL, TOKEN_USE_SQLITE_REVOKE_SQL,
    TokenConsumeOutcome, TokenUseKind, TokenUseRepo, validate_token_use_consume,
    validate_token_use_jti,
};

use crate::store::{SqliteRelationalStore, sql_io_err};

impl TokenUseRepo for SqliteRelationalStore {
    fn consume_token_use(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        expires_at_secs: i64,
        now_secs: i64,
    ) -> Result<TokenConsumeOutcome, CodedError> {
        validate_token_use_consume(jti, expires_at_secs, now_secs)?;
        let conn = self.lock_conn()?;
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
            .map_err(sql_io_err)?;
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
        let conn = self.lock_conn()?;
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
            .map_err(sql_io_err)?;
        Ok(rows > 0)
    }

    fn record_token_revocation(
        &self,
        ctx: &SingleCtx,
        jti: &str,
        expires_at_secs: i64,
        now_secs: i64,
    ) -> Result<(), CodedError> {
        self.record_token_revocations(ctx, &[(jti, expires_at_secs)], now_secs)
    }

    fn record_token_revocations(
        &self,
        ctx: &SingleCtx,
        revocations: &[(&str, i64)],
        now_secs: i64,
    ) -> Result<(), CodedError> {
        for &(jti, _) in revocations {
            validate_token_use_jti(jti)?;
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(sql_io_err)?;
        {
            let mut stmt = tx
                .prepare(TOKEN_USE_SQLITE_REVOKE_SQL)
                .map_err(sql_io_err)?;
            for &(jti, expires_at_secs) in revocations {
                if expires_at_secs <= now_secs {
                    continue;
                }
                stmt.execute(rusqlite::params![
                    ctx.organisation_id().as_str(),
                    TokenUseKind::RevokedJti.as_str(),
                    jti,
                    expires_at_secs,
                ])
                .map_err(sql_io_err)?;
            }
        }
        tx.commit().map_err(sql_io_err)?;
        Ok(())
    }

    fn is_token_use_active(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        now_secs: i64,
    ) -> Result<bool, CodedError> {
        validate_token_use_jti(jti)?;
        let conn = self.lock_conn()?;
        let hit: Option<i64> = conn
            .query_row(
                TOKEN_USE_SQLITE_ACTIVE_SQL,
                rusqlite::params![ctx.organisation_id().as_str(), kind.as_str(), jti, now_secs],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_io_err)?;
        Ok(hit.is_some())
    }

    fn prune_expired_token_uses(&self, now_secs: i64) -> Result<u64, CodedError> {
        let conn = self.lock_conn()?;
        let deleted = conn
            .execute(TOKEN_USE_SQLITE_PRUNE_SQL, rusqlite::params![now_secs])
            .map_err(sql_io_err)?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }
}
