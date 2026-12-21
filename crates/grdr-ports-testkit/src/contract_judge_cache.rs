// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Contract suite for [`JudgeVerdictCacheRepo`] covering hits, pending claims, key invalidation,
//! LRU eviction by last use, and cross-tenant isolation.

use grdr_ports::{
    CouldNotLookCause, JudgeCacheClaim, JudgeCacheKey, JudgeCacheLookup, JudgeCacheStatus,
    JudgePurpose, JudgeVerdict, JudgeVerdictCacheRepo, OrgId, SingleCtx, judge_cache_limits,
};

fn key(org: &OrgId, digest_byte: char, pack_version: &str, model: &str) -> JudgeCacheKey {
    JudgeCacheKey {
        org_id: org.clone(),
        purpose: JudgePurpose::SkillVet,
        content_digest: std::iter::repeat_n(digest_byte, 64).collect(),
        prompt_pack_version: pack_version.into(),
        model_id: model.into(),
    }
}

pub fn assert_judge_cache_contract(repo: &impl JudgeVerdictCacheRepo) -> Result<(), String> {
    let org_a = OrgId::new("org-judge-a").map_err(|e| e.to_string())?;
    let org_b = OrgId::new("org-judge-b").map_err(|e| e.to_string())?;
    let ctx_a = SingleCtx::new(org_a.clone());
    let ctx_b = SingleCtx::new(org_b.clone());
    let lease_ms = 50_i64;
    let (default_lease_ms, max_limit) = judge_cache_limits().map_err(|e| e.to_string())?;

    let k1 = key(&org_a, 'a', "1.0.0", "claude-sonnet-4-20250514");
    if repo
        .get_verdict(&ctx_a, &k1, 100)
        .map_err(|e| e.to_string())?
        != JudgeCacheLookup::Miss
    {
        return Err("expected miss on empty cache".into());
    }

    if repo
        .claim_pending(&ctx_a, &k1, 100, lease_ms, 2)
        .map_err(|e| e.to_string())?
        != JudgeCacheClaim::Acquired
    {
        return Err("expected Acquired on first pending claim".into());
    }
    if repo
        .claim_pending(&ctx_a, &k1, 101, lease_ms, 2)
        .map_err(|e| e.to_string())?
        != JudgeCacheClaim::AlreadyPending
    {
        return Err("expected AlreadyPending on duplicate claim".into());
    }
    if repo
        .get_verdict(&ctx_a, &k1, 102)
        .map_err(|e| e.to_string())?
        != JudgeCacheLookup::Pending
    {
        return Err("expected Pending lookup for in-flight entry".into());
    }

    // Expired pending claim is reclaimed atomically.
    if repo
        .claim_pending(
            &ctx_a,
            &k1,
            100_i64.saturating_add(lease_ms).saturating_add(1),
            lease_ms,
            2,
        )
        .map_err(|e| e.to_string())?
        != JudgeCacheClaim::Acquired
    {
        return Err("expected Acquired when reclaiming expired pending row".into());
    }

    // Tenant B must be rejected when querying org A's key and must see a miss for its own key.
    if repo.get_verdict(&ctx_b, &k1, 103).is_ok() {
        return Err("expected cross-tenant key mismatch to fail".into());
    }
    let k1_b = key(&org_b, 'a', "1.0.0", "claude-sonnet-4-20250514");
    if repo
        .get_verdict(&ctx_b, &k1_b, 103)
        .map_err(|e| e.to_string())?
        != JudgeCacheLookup::Miss
    {
        return Err("org B must not observe org A's cached verdict".into());
    }

    // CouldNotLook must never be stored.
    if repo
        .store_verdict(
            &ctx_a,
            &k1,
            &JudgeVerdict::CouldNotLook {
                cause: CouldNotLookCause::Timeout,
            },
            "judge.timeout",
            160,
            2,
        )
        .is_ok()
    {
        return Err("store_verdict must reject CouldNotLook".into());
    }

    // Oversized max_entries must be rejected.
    if repo
        .store_verdict(
            &ctx_a,
            &k1,
            &JudgeVerdict::Benign,
            "judge.benign",
            160,
            max_limit.saturating_add(1),
        )
        .is_ok()
    {
        return Err("store_verdict must reject max_entries above limits.toml bound".into());
    }

    repo.store_verdict(
        &ctx_a,
        &k1,
        &JudgeVerdict::Suspicious,
        "judge.suspicious",
        200,
        2,
    )
    .map_err(|e| e.to_string())?;
    // Older recorded_at_ms write must be ignored; newer hit keeps monotonic last_used_at_ms.
    repo.store_verdict(&ctx_a, &k1, &JudgeVerdict::Benign, "judge.benign", 180, 2)
        .map_err(|e| e.to_string())?;
    let hit = repo
        .get_verdict(&ctx_a, &k1, 220)
        .map_err(|e| e.to_string())?;
    match hit {
        JudgeCacheLookup::Hit(entry) => {
            let expected_status = JudgeCacheStatus::Resolved {
                verdict: JudgeVerdict::Suspicious,
                reason_code: "judge.suspicious".into(),
                recorded_at_ms: 200,
            };
            if entry.status != expected_status {
                return Err(format!(
                    "expected resolved status {expected_status:?}, got {:?}",
                    entry.status
                ));
            }
            if entry.last_used_at_ms != 220 {
                return Err("expected hit to refresh last_used_at_ms".into());
            }
        }
        other => return Err(format!("expected Hit, got {other:?}")),
    }
    // Earlier timestamp lookup must not move last_used_at_ms backward.
    match repo
        .get_verdict(&ctx_a, &k1, 150)
        .map_err(|e| e.to_string())?
    {
        JudgeCacheLookup::Hit(entry) if entry.last_used_at_ms != 220 => {
            return Err("expected last_used_at_ms to stay monotonic".into());
        }
        JudgeCacheLookup::Hit(_) => {}
        other => return Err(format!("expected Hit, got {other:?}")),
    }

    // Version bump or model change must miss.
    let k_pack_bump = key(&org_a, 'a', "1.0.1", "claude-sonnet-4-20250514");
    let k_model_bump = key(&org_a, 'a', "1.0.0", "gpt-4o-2024-08-06");
    if repo
        .get_verdict(&ctx_a, &k_pack_bump, 221)
        .map_err(|e| e.to_string())?
        != JudgeCacheLookup::Miss
        || repo
            .get_verdict(&ctx_a, &k_model_bump, 221)
            .map_err(|e| e.to_string())?
            != JudgeCacheLookup::Miss
    {
        return Err("prompt-pack or model change must miss cache".into());
    }

    // LRU eviction: store k2 at t=230, touch k1 at t=240, store k3 at t=250 with max_entries=2 -> k2 evicted.
    let k2 = key(&org_a, 'b', "1.0.0", "claude-sonnet-4-20250514");
    let k3 = key(&org_a, 'c', "1.0.0", "claude-sonnet-4-20250514");
    repo.store_verdict(&ctx_a, &k2, &JudgeVerdict::Benign, "judge.benign", 230, 2)
        .map_err(|e| e.to_string())?;
    let _ = repo
        .get_verdict(&ctx_a, &k1, 240)
        .map_err(|e| e.to_string())?;
    repo.store_verdict(
        &ctx_a,
        &k3,
        &JudgeVerdict::Malicious,
        "judge.malicious",
        250,
        2,
    )
    .map_err(|e| e.to_string())?;

    if repo.count_entries(&ctx_a).map_err(|e| e.to_string())? != 2 {
        return Err("expected LRU bound to keep exactly 2 entries".into());
    }
    if repo
        .get_verdict(&ctx_a, &k2, 260)
        .map_err(|e| e.to_string())?
        != JudgeCacheLookup::Miss
    {
        return Err("expected least-recently-used entry k2 to be evicted".into());
    }
    if !matches!(
        repo.get_verdict(&ctx_a, &k1, 260)
            .map_err(|e| e.to_string())?,
        JudgeCacheLookup::Hit(_)
    ) {
        return Err("expected recently-used entry k1 to stay cached".into());
    }

    // Pending release works only on pending rows matching started_at_ms.
    if repo
        .release_pending(&ctx_a, &k1, 200)
        .map_err(|e| e.to_string())?
    {
        return Err("release_pending must not delete a resolved row".into());
    }
    let k4 = key(&org_a, 'd', "1.0.0", "claude-sonnet-4-20250514");
    if repo
        .claim_pending(&ctx_a, &k4, 270, lease_ms, 2)
        .map_err(|e| e.to_string())?
        != JudgeCacheClaim::Acquired
    {
        return Err("claim_pending should evict coldest resolved row to stay within cap".into());
    }
    if repo.count_entries(&ctx_a).map_err(|e| e.to_string())? != 2 {
        return Err("claim_pending must enforce max_entries per organisation".into());
    }
    if repo
        .release_pending(&ctx_a, &k4, 269)
        .map_err(|e| e.to_string())?
    {
        return Err("release_pending with stale started_at_ms must not delete active claim".into());
    }
    if !repo
        .release_pending(&ctx_a, &k4, 270)
        .map_err(|e| e.to_string())?
    {
        return Err("release_pending must remove an active pending row matching lease".into());
    }

    // Eviction drops expired pending rows ahead of resolved rows.
    let org_c = OrgId::new("org-judge-c").map_err(|e| e.to_string())?;
    let ctx_c = SingleCtx::new(org_c.clone());
    let kp = key(&org_c, '1', "1.0.0", "claude-sonnet-4-20250514");
    let kr1 = key(&org_c, '2', "1.0.0", "claude-sonnet-4-20250514");
    let kr2 = key(&org_c, '3', "1.0.0", "claude-sonnet-4-20250514");
    let _ = repo
        .claim_pending(&ctx_c, &kp, 100, default_lease_ms, 2)
        .map_err(|e| e.to_string())?;
    let later = 100_i64
        .saturating_add(default_lease_ms)
        .saturating_add(1_000);
    repo.store_verdict(
        &ctx_c,
        &kr1,
        &JudgeVerdict::Benign,
        "judge.benign",
        later,
        2,
    )
    .map_err(|e| e.to_string())?;
    repo.store_verdict(
        &ctx_c,
        &kr2,
        &JudgeVerdict::Suspicious,
        "judge.suspicious",
        later.saturating_add(10),
        2,
    )
    .map_err(|e| e.to_string())?;
    if repo
        .get_verdict(&ctx_c, &kp, later.saturating_add(20))
        .map_err(|e| e.to_string())?
        != JudgeCacheLookup::Miss
    {
        return Err("expired pending row must be evicted ahead of resolved rows".into());
    }

    // Saturated unexpired pending rows block new claims without exceeding max_entries.
    let org_d = OrgId::new("org-judge-d").map_err(|e| e.to_string())?;
    let ctx_d = SingleCtx::new(org_d.clone());
    let kd1 = key(&org_d, '4', "1.0.0", "claude-sonnet-4-20250514");
    let kd2 = key(&org_d, '5', "1.0.0", "claude-sonnet-4-20250514");
    if repo
        .claim_pending(&ctx_d, &kd1, 100, default_lease_ms, 1)
        .map_err(|e| e.to_string())?
        != JudgeCacheClaim::Acquired
    {
        return Err("expected first claim under cap=1 to acquire".into());
    }
    if repo
        .claim_pending(&ctx_d, &kd2, 101, default_lease_ms, 1)
        .map_err(|e| e.to_string())?
        != JudgeCacheClaim::AlreadyPending
    {
        return Err("expected second claim to be refused while cap=1 pending is active".into());
    }
    if repo.count_entries(&ctx_d).map_err(|e| e.to_string())? != 1 {
        return Err("unexpired pending rows must not exceed max_entries".into());
    }
    Ok(())
}
