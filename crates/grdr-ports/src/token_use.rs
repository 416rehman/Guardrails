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
    /// A session, instance, device or sponsor whose tokens issued up to a time are revoked.
    RevokedTarget,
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

/// One token or target set checked against the deny list. A token is revoked when its
/// `RevokedJti` record expires after `now_secs`, or when a `RevokedTarget` record for one of
/// `target_keys` expires at or after `target_floor_secs`. Pass `jti: None` to check targets
/// alone (for example before signing a new token at `target_floor_secs = now_secs`).
#[derive(Debug, Clone, Copy)]
pub struct TokenRevocationQuery<'a> {
    pub jti: Option<&'a str>,
    pub now_secs: i64,
    pub target_keys: &'a [&'a str],
    pub target_floor_secs: i64,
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

    /// Persist `(kind, jti, expires_at_secs)` revocations in one transaction, each keeping the
    /// latest expiry. `kind` must be `RevokedJti` or `RevokedTarget`.
    ///
    /// A row is written whatever the caller's clock says: a replica whose clock runs fast must
    /// not skip a revocation that a slower replica still needs. Pruning removes it once expired.
    fn record_token_revocations(
        &self,
        ctx: &SingleCtx,
        revocations: &[(TokenUseKind, &str, i64)],
    ) -> Result<(), CodedError>;

    /// Return `true` when the token in `query` is revoked by id or by one of its targets.
    fn is_token_revoked(
        &self,
        ctx: &SingleCtx,
        query: &TokenRevocationQuery<'_>,
    ) -> Result<bool, CodedError> {
        is_token_revoked_by_reads(self, ctx, query)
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
            Self::RevokedTarget => "revoked_target",
            Self::IdJag => "id_jag",
            Self::DpopProof => "dpop_proof",
            Self::SsfEvent => "ssf_event",
            Self::WorkloadOidcEnrol => "workload_oidc_enrol",
            Self::HardwareNonce => "hardware_nonce",
        }
    }
}

/// Validate a revocation batch before any row is written.
pub fn validate_token_revocations(
    revocations: &[(TokenUseKind, &str, i64)],
) -> Result<(), CodedError> {
    for &(kind, jti, _) in revocations {
        validate_token_use_jti(jti)?;
        if !matches!(kind, TokenUseKind::RevokedJti | TokenUseKind::RevokedTarget) {
            return Err(CodedError::new(
                CODE_TENANT_INVALID_ID,
                "Only revoked token ids and revoked targets can be recorded as revocations.",
                "Record one-time token uses with consume_token_use.",
            ));
        }
    }
    Ok(())
}

/// Answer a deny-list query with one active-record read per key, for stores where a read is local.
pub fn is_token_revoked_by_reads<R: TokenUseRepo + ?Sized>(
    repo: &R,
    ctx: &SingleCtx,
    query: &TokenRevocationQuery<'_>,
) -> Result<bool, CodedError> {
    validate_token_revocation_query(query)?;
    if let Some(jti) = query.jti
        && repo.is_token_use_active(ctx, TokenUseKind::RevokedJti, jti, query.now_secs)?
    {
        return Ok(true);
    }
    // A record is active above `floor - 1`, that is at or after the floor.
    let before_floor = query.target_floor_secs.saturating_sub(1);
    for key in query.target_keys {
        if repo.is_token_use_active(ctx, TokenUseKind::RevokedTarget, key, before_floor)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Validate a deny-list query: an optional well-formed token id and target keys.
pub fn validate_token_revocation_query(query: &TokenRevocationQuery<'_>) -> Result<(), CodedError> {
    if let Some(jti) = query.jti {
        validate_token_use_jti(jti)?;
    }
    query
        .target_keys
        .iter()
        .try_for_each(|key| validate_token_use_jti(key))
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
