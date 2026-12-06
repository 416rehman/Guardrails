// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cross-replica one-time token ledger and jti deny list (`#598`).
//!
//! Governing design: `docs/design/15-identity-and-credential-broker.md` §1 item 8 (jti deny
//! list), the ID-JAG adapter row and acceptance 15-26 (single use by jti), and
//! `docs/design/20-server-platform-and-storage.md` (shared relational store). Replicas share
//! replay state the way RFC 9449 §11.1 asks of DPoP `jti` tracking across servers.

use grdr_model::CodedError;

use crate::tenant::{CODE_TENANT_INVALID_ID, SingleCtx};

/// A one-time record must expire after the time it is consumed at.
pub const CODE_TOKEN_USE_WINDOW: &str = "GRDR-TOKEN-0001";

pub const TOKEN_USE_SQLITE_CONSUME_SQL: &str =
    "INSERT INTO token_use_ledger (organisation_id, kind, jti, expires_at_secs)
     VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT (organisation_id, kind, jti) DO UPDATE SET
         expires_at_secs = excluded.expires_at_secs
     WHERE token_use_ledger.expires_at_secs <= ?5";

pub const TOKEN_USE_SQLITE_REVOKE_SQL: &str =
    "INSERT INTO token_use_ledger (organisation_id, kind, jti, expires_at_secs)
     VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT (organisation_id, kind, jti) DO UPDATE SET
         expires_at_secs = MAX(token_use_ledger.expires_at_secs, excluded.expires_at_secs)";

pub const TOKEN_USE_SQLITE_ACTIVE_SQL: &str = "SELECT 1 FROM token_use_ledger
     WHERE organisation_id = ?1 AND kind = ?2 AND jti = ?3 AND expires_at_secs > ?4
     LIMIT 1";

pub const TOKEN_USE_SQLITE_RELEASE_SQL: &str = "DELETE FROM token_use_ledger
     WHERE organisation_id = ?1 AND kind = ?2 AND jti = ?3 AND expires_at_secs = ?4";

pub const TOKEN_USE_SQLITE_PRUNE_SQL: &str =
    "DELETE FROM token_use_ledger WHERE expires_at_secs <= ?1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenUseKind {
    RevokedJti,
    IdJag,
    DpopProof,
    SsfEvent,
    WorkloadOidcEnrol,
    HardwareNonce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenConsumeOutcome {
    Accepted,
    AlreadyUsed,
}

pub trait TokenUseRepo: Send + Sync {
    /// Atomically consume `(ctx.organisation_id(), kind, jti)` if absent or expired (`<= now_secs`).
    /// Fails with [`CODE_TOKEN_USE_WINDOW`] when `expires_at_secs <= now_secs`, since such a
    /// record would be expired the moment it is written and every replay would be accepted.
    fn consume_token_use(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        expires_at_secs: i64,
        now_secs: i64,
    ) -> Result<TokenConsumeOutcome, CodedError>;

    /// Remove the record a caller consumed with `expires_at_secs` because it could not apply
    /// the message, so the sender's retransmission is accepted. A record written by a later
    /// consumer (different expiry) is kept. Returns `true` when a record was removed.
    fn release_token_use(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        expires_at_secs: i64,
    ) -> Result<bool, CodedError>;

    /// Persist a token revocation until `expires_at_secs`, retaining the latest expiry.
    ///
    /// The row is written whatever the caller's clock says: a replica whose clock runs fast must
    /// not skip a revocation that a slower replica still needs. Pruning removes it once expired.
    fn record_token_revocation(
        &self,
        ctx: &SingleCtx,
        jti: &str,
        expires_at_secs: i64,
    ) -> Result<(), CodedError>;

    /// Persist a batch of token revocations; store adapters write the batch in one transaction.
    fn record_token_revocations(
        &self,
        ctx: &SingleCtx,
        revocations: &[(&str, i64)],
    ) -> Result<(), CodedError> {
        for &(jti, _) in revocations {
            validate_token_use_jti(jti)?;
        }
        for &(jti, expires_at_secs) in revocations {
            self.record_token_revocation(ctx, jti, expires_at_secs)?;
        }
        Ok(())
    }

    /// Return `true` when `(ctx.organisation_id(), kind, jti)` exists and `expires_at_secs > now_secs`.
    fn is_token_use_active(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        now_secs: i64,
    ) -> Result<bool, CodedError>;

    /// Delete expired records (`expires_at_secs <= now_secs`), returning the deleted row count.
    fn prune_expired_token_uses(&self, now_secs: i64) -> Result<u64, CodedError>;
}

impl TokenUseKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RevokedJti => "revoked_jti",
            Self::IdJag => "id_jag",
            Self::DpopProof => "dpop_proof",
            Self::SsfEvent => "ssf_event",
            Self::WorkloadOidcEnrol => "workload_oidc_enrol",
            Self::HardwareNonce => "hardware_nonce",
        }
    }
}

pub fn validate_token_use_jti(jti: &str) -> Result<(), CodedError> {
    if jti.is_empty() || jti.trim() != jti || jti.chars().any(char::is_control) {
        return Err(CodedError::new(
            CODE_TENANT_INVALID_ID,
            "The token ledger identifier is empty, untrimmed, or contains control characters.",
            "Pass a trimmed non-empty token identifier without ASCII control characters.",
        ));
    }
    Ok(())
}

/// Validate a consume request: a well-formed identifier and an expiry after `now_secs`.
pub fn validate_token_use_consume(
    jti: &str,
    expires_at_secs: i64,
    now_secs: i64,
) -> Result<(), CodedError> {
    validate_token_use_jti(jti)?;
    if expires_at_secs <= now_secs {
        return Err(CodedError::new(
            CODE_TOKEN_USE_WINDOW,
            "The one-time token record expires at or before the time it is consumed.",
            "Pass an expiry later than the current time, such as the token's exp claim.",
        ));
    }
    Ok(())
}
