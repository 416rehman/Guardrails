// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Contract and concurrency checks for cross-replica [`TokenUseRepo`] implementations (`#598`).

use std::sync::Barrier;

use grdr_ports::{
    CODE_TOKEN_USE_WINDOW, OrgId, RelationalStorePort, SingleCtx, TokenConsumeOutcome,
    TokenRevocationQuery, TokenUseKind,
};

const REVOKED: TokenUseKind = TokenUseKind::RevokedJti;

pub fn assert_token_use_contract(store: &impl RelationalStorePort) -> Result<(), String> {
    let org_a = OrgId::new("org-token-a").map_err(|e| e.to_string())?;
    let org_b = OrgId::new("org-token-b").map_err(|e| e.to_string())?;
    let ctx_a = SingleCtx::new(org_a);
    let ctx_b = SingleCtx::new(org_b);

    let first = store
        .consume_token_use(&ctx_a, TokenUseKind::IdJag, "id-jag-1", 1_100, 1_000)
        .map_err(|e| e.to_string())?;
    if first != TokenConsumeOutcome::Accepted {
        return Err("expected initial consume_token_use to be Accepted".into());
    }
    let replay = store
        .consume_token_use(&ctx_a, TokenUseKind::IdJag, "id-jag-1", 1_100, 1_000)
        .map_err(|e| e.to_string())?;
    if replay != TokenConsumeOutcome::AlreadyUsed {
        return Err("expected replay consume_token_use to be AlreadyUsed".into());
    }
    if !store
        .is_token_use_active(&ctx_a, TokenUseKind::IdJag, "id-jag-1", 1_000)
        .map_err(|e| e.to_string())?
    {
        return Err("expected active token use before expiry".into());
    }
    if store
        .consume_token_use(&ctx_b, TokenUseKind::IdJag, "id-jag-1", 1_100, 1_000)
        .map_err(|e| e.to_string())?
        != TokenConsumeOutcome::Accepted
    {
        return Err("expected organisation isolation on consume_token_use".into());
    }
    if store
        .consume_token_use(&ctx_a, TokenUseKind::DpopProof, "id-jag-1", 1_100, 1_000)
        .map_err(|e| e.to_string())?
        != TokenConsumeOutcome::Accepted
    {
        return Err("expected kind isolation on consume_token_use".into());
    }
    if store
        .is_token_use_active(&ctx_a, TokenUseKind::IdJag, "id-jag-1", 1_100)
        .map_err(|e| e.to_string())?
    {
        return Err("expected expired token use to be inactive at boundary".into());
    }
    if store
        .consume_token_use(&ctx_a, TokenUseKind::IdJag, "id-jag-1", 1_200, 1_100)
        .map_err(|e| e.to_string())?
        != TokenConsumeOutcome::Accepted
    {
        return Err("expected expired entry to be replaceable".into());
    }

    store
        .record_token_revocations(&ctx_a, &[(REVOKED, "rev-jti-1", 1_300)])
        .map_err(|e| e.to_string())?;
    store
        .record_token_revocations(&ctx_a, &[(REVOKED, "rev-jti-1", 1_150)])
        .map_err(|e| e.to_string())?;
    if !store
        .is_token_use_active(&ctx_a, TokenUseKind::RevokedJti, "rev-jti-1", 1_250)
        .map_err(|e| e.to_string())?
    {
        return Err("expected revocation expiry to retain max horizon".into());
    }
    if store
        .is_token_use_active(&ctx_b, TokenUseKind::RevokedJti, "rev-jti-1", 1_050)
        .map_err(|e| e.to_string())?
    {
        return Err("expected revocation to stay scoped per organisation".into());
    }

    let pruned = store
        .prune_expired_token_uses(1_250)
        .map_err(|e| e.to_string())?;
    if pruned == 0 {
        return Err("expected prune_expired_token_uses to delete expired records".into());
    }
    if !store
        .is_token_use_active(&ctx_a, TokenUseKind::RevokedJti, "rev-jti-1", 1_250)
        .map_err(|e| e.to_string())?
    {
        return Err("expected active revocation to survive pruning".into());
    }

    if store
        .consume_token_use(&ctx_a, TokenUseKind::IdJag, " untrimmed ", 1_500, 1_000)
        .is_ok()
    {
        return Err("expected untrimmed token identifier to be rejected".into());
    }
    assert_consume_window_and_release(store, &ctx_a, &ctx_b)?;
    if store
        .record_token_revocations(
            &ctx_a,
            &[
                (REVOKED, "batch-ok-never-committed", 1_500),
                (REVOKED, " bad-jti", 1_500),
            ],
        )
        .is_ok()
    {
        return Err("expected invalid batch revocation to reject atomically".into());
    }
    if store
        .is_token_use_active(
            &ctx_a,
            TokenUseKind::RevokedJti,
            "batch-ok-never-committed",
            1_000,
        )
        .map_err(|e| e.to_string())?
    {
        return Err("expected rejected batch revocation to leave no partial state".into());
    }
    store
        .record_token_revocations(
            &ctx_a,
            &[
                (REVOKED, "batch-rev-1", 1_400),
                (REVOKED, "batch-rev-2", 1_450),
            ],
        )
        .map_err(|e| e.to_string())?;
    if !store
        .is_token_use_active(&ctx_a, TokenUseKind::RevokedJti, "batch-rev-1", 1_350)
        .map_err(|e| e.to_string())?
        || !store
            .is_token_use_active(&ctx_a, TokenUseKind::RevokedJti, "batch-rev-2", 1_350)
            .map_err(|e| e.to_string())?
    {
        return Err("expected atomic batch revocation to persist all entries".into());
    }
    assert_target_revocations(store, &ctx_a, &ctx_b)
}

/// A target record revokes every token whose floor is at or below its expiry, in its own
/// organisation only, and only revocation kinds can be recorded as revocations.
fn assert_target_revocations(
    store: &impl RelationalStorePort,
    ctx_a: &SingleCtx,
    ctx_b: &SingleCtx,
) -> Result<(), String> {
    if store
        .record_token_revocations(ctx_a, &[(TokenUseKind::IdJag, "not-a-revocation", 2_000)])
        .is_ok()
    {
        return Err("expected a one-time use kind to be refused as a revocation".into());
    }
    store
        .record_token_revocations(ctx_a, &[(TokenUseKind::RevokedTarget, "target-1", 2_000)])
        .map_err(|e| e.to_string())?;
    let query = |jti, floor| TokenRevocationQuery {
        jti,
        now_secs: 1_000,
        target_keys: &["unrelated", "target-1"],
        target_floor_secs: floor,
    };
    let revoked = |ctx: &SingleCtx, jti, floor| {
        store
            .is_token_revoked(ctx, &query(jti, floor))
            .map_err(|e| e.to_string())
    };
    if !revoked(ctx_a, Some("fresh-jti"), 2_000)? {
        return Err("expected a token at the target floor to be revoked".into());
    }
    if !revoked(ctx_a, None, 2_000)? {
        return Err("expected a target-only check at the target floor to be revoked".into());
    }
    if revoked(ctx_a, Some("fresh-jti"), 2_001)? || revoked(ctx_a, None, 2_001)? {
        return Err("expected a token issued after the target revocation to pass".into());
    }
    if revoked(ctx_b, Some("fresh-jti"), 1_500)? {
        return Err("expected a target revocation to stay scoped per organisation".into());
    }
    if !revoked(ctx_a, Some("rev-jti-1"), 2_001)? {
        return Err("expected a revoked token id to be revoked whatever its targets".into());
    }
    Ok(())
}

pub fn assert_token_use_race(store: &(impl RelationalStorePort + Sync)) -> Result<(), String> {
    let org = OrgId::new("org-token-race").map_err(|e| e.to_string())?;
    let ctx = SingleCtx::new(org);
    let workers = 4usize;
    let barrier = Barrier::new(workers);
    let outcomes = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(|| {
                barrier.wait();
                store.consume_token_use(&ctx, TokenUseKind::IdJag, "race-jti-1", 2_000, 1_000)
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().map_err(|_| "worker panicked".to_string()))
            .collect::<Result<Vec<_>, String>>()
    })?;
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for outcome in outcomes {
        match outcome.map_err(|e| e.to_string())? {
            TokenConsumeOutcome::Accepted => accepted = accepted.saturating_add(1),
            TokenConsumeOutcome::AlreadyUsed => rejected = rejected.saturating_add(1),
        }
    }
    if accepted != 1 || rejected != workers.saturating_sub(1) {
        return Err(format!(
            "expected 1 accepted and {} rejected, got accepted={accepted} rejected={rejected}",
            workers.saturating_sub(1)
        ));
    }
    Ok(())
}

fn assert_consume_window_and_release(
    store: &impl RelationalStorePort,
    ctx_a: &SingleCtx,
    ctx_b: &SingleCtx,
) -> Result<(), String> {
    for expires_at in [999, 1_000] {
        match store.consume_token_use(ctx_a, TokenUseKind::SsfEvent, "window-1", expires_at, 1_000)
        {
            Err(err) if err.code == CODE_TOKEN_USE_WINDOW => {}
            other => {
                return Err(format!(
                    "expected expiry {expires_at} at now 1000 to fail with {CODE_TOKEN_USE_WINDOW}, got {other:?}"
                ));
            }
        }
    }
    if store
        .is_token_use_active(ctx_a, TokenUseKind::SsfEvent, "window-1", 900)
        .map_err(|e| e.to_string())?
    {
        return Err("expected a refused consume to write nothing".into());
    }

    let consume = |ctx: &SingleCtx, expires_at: i64, now: i64| {
        store
            .consume_token_use(ctx, TokenUseKind::SsfEvent, "release-1", expires_at, now)
            .map_err(|e| e.to_string())
    };
    if consume(ctx_a, 1_400, 1_000)? != TokenConsumeOutcome::Accepted {
        return Err("expected first SET consume to be accepted".into());
    }
    if store
        .release_token_use(ctx_b, TokenUseKind::SsfEvent, "release-1", 1_400)
        .map_err(|e| e.to_string())?
    {
        return Err("expected release to stay scoped per organisation".into());
    }
    if store
        .release_token_use(ctx_a, TokenUseKind::SsfEvent, "release-1", 1_399)
        .map_err(|e| e.to_string())?
    {
        return Err("expected release with another consumer's expiry to keep the record".into());
    }
    if consume(ctx_a, 1_400, 1_000)? != TokenConsumeOutcome::AlreadyUsed {
        return Err("expected the record to survive a mismatched release".into());
    }
    if !store
        .release_token_use(ctx_a, TokenUseKind::SsfEvent, "release-1", 1_400)
        .map_err(|e| e.to_string())?
    {
        return Err("expected release of the consumed record to remove it".into());
    }
    if consume(ctx_a, 1_400, 1_000)? != TokenConsumeOutcome::Accepted {
        return Err("expected a released record to be consumable again".into());
    }
    Ok(())
}
