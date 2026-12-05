// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{
    SingleCtx, TokenConsumeOutcome, TokenUseKind, TokenUseRepo, validate_token_use_consume,
    validate_token_use_jti,
};

use crate::mem_relational::{MemoryRelationalStore, lock_rel};

impl TokenUseRepo for MemoryRelationalStore {
    fn consume_token_use(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        expires_at_secs: i64,
        now_secs: i64,
    ) -> Result<TokenConsumeOutcome, CodedError> {
        validate_token_use_consume(jti, expires_at_secs, now_secs)?;
        let mut g = lock_rel(&self.inner)?;
        let key = (
            ctx.organisation_id().as_str().to_string(),
            kind.as_str(),
            jti.to_string(),
        );
        if let Some(&existing_expiry) = g.token_uses.get(&key)
            && existing_expiry > now_secs
        {
            return Ok(TokenConsumeOutcome::AlreadyUsed);
        }
        g.token_uses.insert(key, expires_at_secs);
        Ok(TokenConsumeOutcome::Accepted)
    }

    fn release_token_use(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        expires_at_secs: i64,
    ) -> Result<bool, CodedError> {
        validate_token_use_jti(jti)?;
        let mut g = lock_rel(&self.inner)?;
        let key = (
            ctx.organisation_id().as_str().to_string(),
            kind.as_str(),
            jti.to_string(),
        );
        if g.token_uses.get(&key) != Some(&expires_at_secs) {
            return Ok(false);
        }
        g.token_uses.remove(&key);
        Ok(true)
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
        let mut g = lock_rel(&self.inner)?;
        for &(jti, expires_at_secs) in revocations {
            if expires_at_secs <= now_secs {
                continue;
            }
            let key = (
                ctx.organisation_id().as_str().to_string(),
                TokenUseKind::RevokedJti.as_str(),
                jti.to_string(),
            );
            let merged = g
                .token_uses
                .get(&key)
                .copied()
                .map_or(expires_at_secs, |prev| prev.max(expires_at_secs));
            g.token_uses.insert(key, merged);
        }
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
        let g = lock_rel(&self.inner)?;
        let key = (
            ctx.organisation_id().as_str().to_string(),
            kind.as_str(),
            jti.to_string(),
        );
        Ok(g.token_uses.get(&key).is_some_and(|&exp| exp > now_secs))
    }

    fn prune_expired_token_uses(&self, now_secs: i64) -> Result<u64, CodedError> {
        let mut g = lock_rel(&self.inner)?;
        let before = g.token_uses.len();
        g.token_uses.retain(|_, exp| *exp > now_secs);
        let removed = before.saturating_sub(g.token_uses.len());
        Ok(u64::try_from(removed).unwrap_or(0))
    }
}
