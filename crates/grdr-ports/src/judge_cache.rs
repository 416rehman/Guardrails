// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Tenant-scoped, digest-keyed judge verdict cache port and SQLite statements (`docs/design/19`).

use serde::{Deserialize, Serialize};

use grdr_model::CodedError;

use crate::ai::{CODE_AI_SETTING_INVALID, JudgePurpose};
use crate::ai_verdict::JudgeVerdict;
use crate::ai_wire::judge_limits;
use crate::tenant::{CODE_TENANT_INVALID_ID, OrgId, SingleCtx};

pub const SQLITE_JUDGE_CACHE_GET_SQL: &str =
    "SELECT status, verdict, could_not_look_cause, reason_code, started_at_ms, recorded_at_ms, last_used_at_ms
     FROM judge_verdict_cache
     WHERE organisation_id = ?1 AND purpose = ?2 AND content_digest = ?3
       AND prompt_pack_version = ?4 AND model_id = ?5
     LIMIT 1";

pub const SQLITE_JUDGE_CACHE_TOUCH_SQL: &str =
    "UPDATE judge_verdict_cache SET last_used_at_ms = MAX(last_used_at_ms, ?6)
     WHERE organisation_id = ?1 AND purpose = ?2 AND content_digest = ?3
       AND prompt_pack_version = ?4 AND model_id = ?5 AND status = 'resolved'";

pub const SQLITE_JUDGE_CACHE_CLAIM_SQL: &str = "INSERT INTO judge_verdict_cache (
         organisation_id, purpose, content_digest, prompt_pack_version, model_id,
         status, verdict, could_not_look_cause, reason_code,
         started_at_ms, recorded_at_ms, last_used_at_ms
     ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', NULL, NULL, 'pending', ?6, NULL, ?6)
     ON CONFLICT (organisation_id, purpose, content_digest, prompt_pack_version, model_id)
     DO UPDATE SET
         started_at_ms = excluded.started_at_ms,
         last_used_at_ms = MAX(judge_verdict_cache.last_used_at_ms, excluded.last_used_at_ms)
     WHERE judge_verdict_cache.status = 'pending'
       AND judge_verdict_cache.started_at_ms <= ?7";

pub const SQLITE_JUDGE_CACHE_STORE_SQL: &str = "INSERT INTO judge_verdict_cache (
         organisation_id, purpose, content_digest, prompt_pack_version, model_id,
         status, verdict, could_not_look_cause, reason_code,
         started_at_ms, recorded_at_ms, last_used_at_ms
     ) VALUES (?1, ?2, ?3, ?4, ?5, 'resolved', ?6, ?7, ?8, ?9, ?9, ?9)
     ON CONFLICT (organisation_id, purpose, content_digest, prompt_pack_version, model_id)
     DO UPDATE SET
         status = 'resolved',
         verdict = excluded.verdict,
         could_not_look_cause = excluded.could_not_look_cause,
         reason_code = excluded.reason_code,
         recorded_at_ms = excluded.recorded_at_ms,
         last_used_at_ms = MAX(judge_verdict_cache.last_used_at_ms, excluded.last_used_at_ms)
     WHERE judge_verdict_cache.status = 'pending'
        OR excluded.recorded_at_ms >= judge_verdict_cache.recorded_at_ms";

pub const SQLITE_JUDGE_CACHE_EVICT_SQL: &str = "DELETE FROM judge_verdict_cache
     WHERE organisation_id = ?1
       AND NOT (status = 'pending' AND started_at_ms > ?2)
       AND rowid IN (
           SELECT rowid FROM judge_verdict_cache
           WHERE organisation_id = ?1
           ORDER BY CASE
                      WHEN status = 'pending' AND started_at_ms > ?2 THEN 0
                      WHEN status = 'resolved' THEN 1
                      ELSE 2
                    END ASC,
                    last_used_at_ms DESC, purpose DESC, content_digest DESC,
                    prompt_pack_version DESC, model_id DESC
           LIMIT -1 OFFSET ?3
       )";

pub const SQLITE_JUDGE_CACHE_RELEASE_PENDING_SQL: &str = "DELETE FROM judge_verdict_cache
     WHERE organisation_id = ?1 AND purpose = ?2 AND content_digest = ?3
       AND prompt_pack_version = ?4 AND model_id = ?5 AND status = 'pending'
       AND started_at_ms = ?6";

pub const SQLITE_JUDGE_CACHE_COUNT_SQL: &str =
    "SELECT COUNT(*) FROM judge_verdict_cache WHERE organisation_id = ?1";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JudgeCacheKey {
    pub org_id: OrgId,
    pub purpose: JudgePurpose,
    pub content_digest: String,
    pub prompt_pack_version: String,
    pub model_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum JudgeCacheStatus {
    Pending {
        started_at_ms: i64,
    },
    Resolved {
        verdict: JudgeVerdict,
        reason_code: String,
        recorded_at_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgeCacheEntry {
    pub key: JudgeCacheKey,
    pub status: JudgeCacheStatus,
    pub last_used_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JudgeCacheLookup {
    Hit(JudgeCacheEntry),
    Pending,
    Miss,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JudgeCacheClaim {
    Hit(JudgeCacheEntry),
    AlreadyPending,
    Acquired,
}

pub trait JudgeVerdictCacheRepo: Send + Sync {
    /// Looks up `key` inside `ctx.organisation_id()`. On a resolved hit, bumps `last_used_at_ms`.
    fn get_verdict(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        now_ms: i64,
    ) -> Result<JudgeCacheLookup, CodedError>;

    /// Atomically claims `key` as `pending` (or reclaims an expired pending row past
    /// `pending_lease_ms`) while enforcing `max_entries` per organisation.
    fn claim_pending(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        now_ms: i64,
        pending_lease_ms: i64,
        max_entries: usize,
    ) -> Result<JudgeCacheClaim, CodedError>;

    /// Stores a resolved verdict for `key` and evicts least-recently-used rows above `max_entries`.
    fn store_verdict(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        verdict: &JudgeVerdict,
        reason_code: &str,
        now_ms: i64,
        max_entries: usize,
    ) -> Result<(), CodedError>;

    /// Removes a `pending` claim only if its `started_at_ms` fence matches the caller's lease.
    fn release_pending(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        started_at_ms: i64,
    ) -> Result<bool, CodedError>;

    /// Returns the number of cached entries for `ctx.organisation_id()`.
    fn count_entries(&self, ctx: &SingleCtx) -> Result<usize, CodedError>;
}

/// Validates that `key` belongs to `ctx`, carries a 64-hex lowercase SHA-256 digest, and has
/// bounded trimmed metadata identifiers.
pub fn validate_judge_cache_key(ctx: &SingleCtx, key: &JudgeCacheKey) -> Result<(), CodedError> {
    if ctx.organisation_id() != &key.org_id {
        return Err(CodedError::new(
            CODE_TENANT_INVALID_ID,
            "Judge cache key organisation does not match request tenant context.",
            "Pass a JudgeCacheKey scoped to the caller SingleCtx organisation.",
        ));
    }
    let limits = judge_limits().map_err(CodedError::from)?;
    if key.content_digest.len() != 64
        || !key
            .content_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(cache_err(
            "Judge cache content_digest must be a 64-char lowercase SHA-256 hex digest.",
        ));
    }
    if key.prompt_pack_version.is_empty()
        || key.prompt_pack_version.trim() != key.prompt_pack_version
        || key.prompt_pack_version.len() > limits.max_stop_reason_bytes
        || key.prompt_pack_version.chars().any(char::is_control)
    {
        return Err(cache_err(
            "Judge cache prompt_pack_version is invalid or exceeds bounds.",
        ));
    }
    if key.model_id.is_empty()
        || key.model_id.trim() != key.model_id
        || key.model_id.len() > limits.max_model_id_bytes
        || key.model_id.chars().any(char::is_control)
    {
        return Err(cache_err(
            "Judge cache model_id is invalid or exceeds bounds.",
        ));
    }
    Ok(())
}

pub fn validate_judge_reason_code(reason_code: &str) -> Result<(), CodedError> {
    let limits = judge_limits().map_err(CodedError::from)?;
    if reason_code.is_empty()
        || reason_code.trim() != reason_code
        || reason_code.len() > limits.max_reason_code_bytes
        || !reason_code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(cache_err(
            "Judge cache reason_code must be a bounded identifier without free text.",
        ));
    }
    Ok(())
}

/// Validates cache capacity against `server.judge.cache_max_entries_per_org`.
pub fn validate_judge_cache_max_entries(max_entries: usize) -> Result<i64, CodedError> {
    let limits = judge_limits().map_err(CodedError::from)?;
    if max_entries == 0 || max_entries > limits.cache_max_entries_per_org {
        return Err(cache_err(
            "Judge cache max_entries must lie within 1..=server.judge.cache_max_entries_per_org.",
        ));
    }
    i64::try_from(max_entries)
        .map_err(|_| cache_err("Judge cache max_entries overflows signed 64-bit integer."))
}

/// Validates a pending lease duration against `server.judge.pending_lease_ms`.
pub fn validate_judge_pending_lease_ms(pending_lease_ms: i64) -> Result<(), CodedError> {
    let limits = judge_limits().map_err(CodedError::from)?;
    if pending_lease_ms <= 0 || pending_lease_ms > i64::from(limits.pending_lease_ms) {
        return Err(cache_err(
            "Judge cache pending_lease_ms must lie within 1..=server.judge.pending_lease_ms.",
        ));
    }
    Ok(())
}

/// Returns `(pending_lease_ms, cache_max_entries_per_org)` from `contracts/limits.toml`.
pub fn judge_cache_limits() -> Result<(i64, usize), CodedError> {
    let limits = judge_limits().map_err(CodedError::from)?;
    Ok((
        i64::from(limits.pending_lease_ms),
        limits.cache_max_entries_per_org,
    ))
}

/// Returns the default eviction lease cutoff derived from `server.judge.pending_lease_ms`.
pub fn default_judge_expired_before_ms(now_ms: i64) -> Result<i64, CodedError> {
    let limits = judge_limits().map_err(CodedError::from)?;
    Ok(now_ms.saturating_sub(i64::from(limits.pending_lease_ms)))
}

/// Rejects `CouldNotLook` so transient failures are never cached.
pub fn validate_storable_judge_verdict(verdict: &JudgeVerdict) -> Result<(), CodedError> {
    if matches!(verdict, JudgeVerdict::CouldNotLook { .. }) {
        return Err(cache_err(
            "Judge cache refuses to store CouldNotLook verdicts.",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct RawJudgeCacheRow<'a> {
    pub status: &'a str,
    pub verdict: Option<&'a str>,
    pub cause: Option<&'a str>,
    pub reason_code: &'a str,
    pub started_at_ms: i64,
    pub recorded_at_ms: Option<i64>,
    pub last_used_at_ms: i64,
}

pub fn decode_cache_entry(
    key: &JudgeCacheKey,
    row: RawJudgeCacheRow<'_>,
) -> Result<JudgeCacheEntry, CodedError> {
    let status = match row.status {
        "pending" => JudgeCacheStatus::Pending {
            started_at_ms: row.started_at_ms,
        },
        "resolved" => {
            let raw_verdict = row
                .verdict
                .ok_or_else(|| cache_err("Resolved judge cache row is missing verdict."))?;
            let parsed = JudgeVerdict::from_db(raw_verdict, row.cause)
                .ok_or_else(|| cache_err("Resolved judge cache row holds an unknown verdict."))?;
            JudgeCacheStatus::Resolved {
                verdict: parsed,
                reason_code: row.reason_code.to_owned(),
                recorded_at_ms: row.recorded_at_ms.unwrap_or(row.last_used_at_ms),
            }
        }
        _ => return Err(cache_err("Judge cache row holds an unknown status.")),
    };
    Ok(JudgeCacheEntry {
        key: key.clone(),
        status,
        last_used_at_ms: row.last_used_at_ms,
    })
}

fn cache_err(msg: &str) -> CodedError {
    CodedError::new(
        CODE_AI_SETTING_INVALID,
        msg.to_owned(),
        "Supply valid digest-keyed judge cache fields and structural reason codes only.",
    )
}
