// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{
    JudgeCacheClaim, JudgeCacheEntry, JudgeCacheKey, JudgeCacheLookup, JudgeCacheStatus,
    JudgeVerdict, JudgeVerdictCacheRepo, OrgId, SingleCtx, default_judge_expired_before_ms,
    validate_judge_cache_key, validate_judge_cache_max_entries, validate_judge_pending_lease_ms,
    validate_judge_reason_code, validate_storable_judge_verdict,
};

use crate::mem_relational::{MemoryRelationalStore, lock_rel};

fn evict_mem(
    cache: &mut std::collections::BTreeMap<JudgeCacheKey, JudgeCacheEntry>,
    org: &OrgId,
    expired_before_ms: i64,
    cap: usize,
) {
    let mut org_rows: Vec<(u8, i64, JudgeCacheKey)> = cache
        .iter()
        .filter(|(k, _)| &k.org_id == org)
        .map(|(k, e)| {
            let rank = match e.status {
                JudgeCacheStatus::Pending { started_at_ms }
                    if started_at_ms > expired_before_ms =>
                {
                    0
                }
                JudgeCacheStatus::Resolved { .. } => 1,
                JudgeCacheStatus::Pending { .. } => 2,
            };
            (rank, e.last_used_at_ms, k.clone())
        })
        .collect();
    if org_rows.len() <= cap {
        return;
    }
    org_rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
    });
    for (rank, _, evict_key) in org_rows.into_iter().skip(cap) {
        if rank != 0 {
            cache.remove(&evict_key);
        }
    }
}

impl JudgeVerdictCacheRepo for MemoryRelationalStore {
    fn get_verdict(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        now_ms: i64,
    ) -> Result<JudgeCacheLookup, CodedError> {
        validate_judge_cache_key(ctx, key)?;
        let mut g = lock_rel(&self.inner)?;
        let Some(entry) = g.judge_cache.get_mut(key) else {
            return Ok(JudgeCacheLookup::Miss);
        };
        match entry.status {
            JudgeCacheStatus::Pending { .. } => Ok(JudgeCacheLookup::Pending),
            JudgeCacheStatus::Resolved { .. } => {
                entry.last_used_at_ms = entry.last_used_at_ms.max(now_ms);
                Ok(JudgeCacheLookup::Hit(entry.clone()))
            }
        }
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
        let _ = validate_judge_cache_max_entries(max_entries)?;
        let expired_before_ms = now_ms.saturating_sub(pending_lease_ms);
        let mut g = lock_rel(&self.inner)?;
        if let Some(existing) = g.judge_cache.get_mut(key) {
            return match existing.status {
                JudgeCacheStatus::Pending { started_at_ms }
                    if started_at_ms <= expired_before_ms =>
                {
                    existing.status = JudgeCacheStatus::Pending {
                        started_at_ms: now_ms,
                    };
                    existing.last_used_at_ms = existing.last_used_at_ms.max(now_ms);
                    Ok(JudgeCacheClaim::Acquired)
                }
                JudgeCacheStatus::Pending { .. } => Ok(JudgeCacheClaim::AlreadyPending),
                JudgeCacheStatus::Resolved { .. } => {
                    existing.last_used_at_ms = existing.last_used_at_ms.max(now_ms);
                    Ok(JudgeCacheClaim::Hit(existing.clone()))
                }
            };
        }
        let org = ctx.organisation_id();
        evict_mem(
            &mut g.judge_cache,
            org,
            expired_before_ms,
            max_entries.saturating_sub(1),
        );
        let count = g.judge_cache.keys().filter(|k| &k.org_id == org).count();
        if count >= max_entries {
            return Ok(JudgeCacheClaim::AlreadyPending);
        }
        g.judge_cache.insert(
            key.clone(),
            JudgeCacheEntry {
                key: key.clone(),
                status: JudgeCacheStatus::Pending {
                    started_at_ms: now_ms,
                },
                last_used_at_ms: now_ms,
            },
        );
        Ok(JudgeCacheClaim::Acquired)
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
        let _ = validate_judge_cache_max_entries(max_entries)?;
        let expired_before_ms = default_judge_expired_before_ms(now_ms)?;
        let mut g = lock_rel(&self.inner)?;
        match g.judge_cache.get_mut(key) {
            Some(existing) => {
                let should_update = match existing.status {
                    JudgeCacheStatus::Pending { .. } => true,
                    JudgeCacheStatus::Resolved { recorded_at_ms, .. } => now_ms >= recorded_at_ms,
                };
                if should_update {
                    existing.status = JudgeCacheStatus::Resolved {
                        verdict: *verdict,
                        reason_code: reason_code.to_owned(),
                        recorded_at_ms: now_ms,
                    };
                    existing.last_used_at_ms = existing.last_used_at_ms.max(now_ms);
                }
            }
            None => {
                g.judge_cache.insert(
                    key.clone(),
                    JudgeCacheEntry {
                        key: key.clone(),
                        status: JudgeCacheStatus::Resolved {
                            verdict: *verdict,
                            reason_code: reason_code.to_owned(),
                            recorded_at_ms: now_ms,
                        },
                        last_used_at_ms: now_ms,
                    },
                );
            }
        }
        evict_mem(
            &mut g.judge_cache,
            ctx.organisation_id(),
            expired_before_ms,
            max_entries,
        );
        Ok(())
    }

    fn release_pending(
        &self,
        ctx: &SingleCtx,
        key: &JudgeCacheKey,
        started_at_ms: i64,
    ) -> Result<bool, CodedError> {
        validate_judge_cache_key(ctx, key)?;
        let mut g = lock_rel(&self.inner)?;
        let matches_lease = g.judge_cache.get(key).is_some_and(|e| {
            matches!(
                e.status,
                JudgeCacheStatus::Pending { started_at_ms: s } if s == started_at_ms
            )
        });
        if matches_lease {
            g.judge_cache.remove(key);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn count_entries(&self, ctx: &SingleCtx) -> Result<usize, CodedError> {
        let g = lock_rel(&self.inner)?;
        Ok(g.judge_cache
            .keys()
            .filter(|k| &k.org_id == ctx.organisation_id())
            .count())
    }
}
