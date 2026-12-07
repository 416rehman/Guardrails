// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! One-time token ledger on a live PostgreSQL database (`#598`). Each store opens its own
//! connection pool, so two stores stand for two replicas sharing one database.
//! Run with `--ignored` and `GRDR_TEST_POSTGRES_DSN` naming a disposable database as the
//! unprivileged `grdr_runtime` role. With `GRDR_TEST_POSTGRES_OWNER_DSN` naming the same database
//! as its owner, the tests migrate it first; otherwise it must already be migrated.

use std::sync::{Barrier, OnceLock};
use std::thread;

use grdr_ports::{
    OrgId, SchemaApply, SingleCtx, TokenConsumeOutcome, TokenRevocationQuery, TokenUseKind,
    TokenUseRepo,
};
use grdr_rel_postgres::{PgConnectionPool, PostgresConfig, PostgresRelationalStore};

const DSN_VAR: &str = "GRDR_TEST_POSTGRES_DSN";
const OWNER_DSN_VAR: &str = "GRDR_TEST_POSTGRES_OWNER_DSN";
const FAR_FUTURE_SECS: i64 = 4_000_000_000;
const REVOKED: TokenUseKind = TokenUseKind::RevokedJti;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Apply the schema once per test run through the owner role, when one is configured.
fn migrated() -> Result<(), String> {
    static MIGRATED: OnceLock<Result<(), String>> = OnceLock::new();
    MIGRATED
        .get_or_init(|| {
            let Ok(owner_dsn) = std::env::var(OWNER_DSN_VAR) else {
                return Ok(());
            };
            let config = PostgresConfig::parse_dsn(&owner_dsn)
                .map_err(|e| e.to_string())?
                .with_transport_policy(
                    grdr_ports::transport::BackendTransportPolicy::AdapterDefault,
                );
            PostgresRelationalStore::connect(config)
                .and_then(|owner| owner.apply_schema(SchemaApply::Additive))
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .clone()
}

fn replica() -> TestResult<PostgresRelationalStore> {
    migrated()?;
    let dsn = std::env::var(DSN_VAR)?;
    let config = PostgresConfig::parse_dsn(&dsn)?
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault)
        .with_token_use_statement_timeout_ms(2_000);
    let store = PostgresRelationalStore::connect(config)?;
    store.check_runtime_schema()?;
    Ok(store)
}

fn org(prefix: &str) -> TestResult<SingleCtx> {
    let ticks = jiff::Timestamp::now().as_nanosecond();
    Ok(SingleCtx::new(OrgId::new(format!("org-{prefix}-{ticks}"))?))
}

fn now_secs() -> i64 {
    jiff::Timestamp::now().as_second()
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn concurrent_replicas_accept_a_token_exactly_once() {
    let ctx = org("tok-race").unwrap();
    let workers = 8usize;
    let barrier = Barrier::new(workers);
    let now = now_secs();
    let outcomes: Vec<TokenConsumeOutcome> = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let (ctx, barrier) = (&ctx, &barrier);
                scope.spawn(move || {
                    let store = replica().unwrap();
                    barrier.wait();
                    store
                        .consume_token_use(ctx, TokenUseKind::IdJag, "race-1", now + 300, now)
                        .unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let accepted = outcomes
        .iter()
        .filter(|o| **o == TokenConsumeOutcome::Accepted)
        .count();
    assert_eq!(accepted, 1, "{outcomes:?}");
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn a_second_replica_sees_consumes_and_revocations() {
    let (a, b) = (replica().unwrap(), replica().unwrap());
    let ctx = org("tok-replicas").unwrap();
    let now = now_secs();
    assert_eq!(
        a.consume_token_use(&ctx, TokenUseKind::DpopProof, "proof-1", now + 300, now)
            .unwrap(),
        TokenConsumeOutcome::Accepted
    );
    assert_eq!(
        b.consume_token_use(&ctx, TokenUseKind::DpopProof, "proof-1", now + 300, now)
            .unwrap(),
        TokenConsumeOutcome::AlreadyUsed
    );
    a.record_token_revocations(&ctx, &[(REVOKED, "jti-1", now + 300)])
        .unwrap();
    assert!(
        b.is_token_use_active(&ctx, TokenUseKind::RevokedJti, "jti-1", now)
            .unwrap()
    );
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn a_target_revoked_on_one_replica_refuses_its_tokens_on_another() {
    let (a, b) = (replica().unwrap(), replica().unwrap());
    let (ctx, other) = (org("tok-target").unwrap(), org("tok-target-b").unwrap());
    let now = now_secs();
    a.record_token_revocations(
        &ctx,
        &[(TokenUseKind::RevokedTarget, "session-1", now + 900)],
    )
    .unwrap();
    let query = |jti, floor| TokenRevocationQuery {
        jti,
        now_secs: now,
        target_keys: &["device-1", "session-1"],
        target_floor_secs: floor,
    };
    assert!(
        b.is_token_revoked(&ctx, &query(Some("never-revoked"), now + 900))
            .unwrap()
    );
    assert!(b.is_token_revoked(&ctx, &query(None, now + 900)).unwrap());
    assert!(
        !b.is_token_revoked(&ctx, &query(Some("never-revoked"), now + 901))
            .unwrap()
    );
    assert!(!b.is_token_revoked(&ctx, &query(None, now + 901)).unwrap());
    assert!(
        !b.is_token_revoked(&other, &query(Some("never-revoked"), now))
            .unwrap()
    );
    let no_targets = TokenRevocationQuery {
        jti: Some("jti-1"),
        now_secs: now,
        target_keys: &[],
        target_floor_secs: now,
    };
    a.record_token_revocations(&ctx, &[(REVOKED, "jti-1", now + 300)])
        .unwrap();
    assert!(b.is_token_revoked(&ctx, &no_targets).unwrap());
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn a_replica_with_a_fast_clock_cannot_reopen_a_live_record() {
    let (a, b) = (replica().unwrap(), replica().unwrap());
    let ctx = org("tok-skew").unwrap();
    let now = now_secs();
    a.consume_token_use(&ctx, TokenUseKind::IdJag, "skew-1", now + 300, now)
        .unwrap();
    a.record_token_revocations(&ctx, &[(REVOKED, "skew-rev", now + 300)])
        .unwrap();
    let fast = now + 86_400;
    assert_eq!(
        b.consume_token_use(&ctx, TokenUseKind::IdJag, "skew-1", fast + 300, fast)
            .unwrap(),
        TokenConsumeOutcome::AlreadyUsed
    );
    assert!(
        b.is_token_use_active(&ctx, TokenUseKind::RevokedJti, "skew-rev", fast)
            .unwrap()
    );
    b.prune_expired_token_uses(fast).unwrap();
    assert!(
        a.is_token_use_active(&ctx, TokenUseKind::IdJag, "skew-1", now)
            .unwrap()
    );
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn row_level_security_keeps_organisations_apart() {
    let store = replica().unwrap();
    let (ctx_a, ctx_b) = (org("tok-rls-a").unwrap(), org("tok-rls-b").unwrap());
    let now = now_secs();
    store
        .record_token_revocations(&ctx_a, &[(REVOKED, "rls-jti", now + 300)])
        .unwrap();
    assert!(
        !store
            .is_token_use_active(&ctx_b, TokenUseKind::RevokedJti, "rls-jti", now)
            .unwrap()
    );
    assert_eq!(
        store
            .consume_token_use(&ctx_b, TokenUseKind::RevokedJti, "rls-jti", now + 300, now)
            .unwrap(),
        TokenConsumeOutcome::Accepted
    );

    let pool = PgConnectionPool::new(store.config()).unwrap();
    let timeout = store.config().statement_timeout_ms;
    assert!(
        pool.execute_simple("SELECT jti FROM token_use_ledger", timeout)
            .unwrap()
            .is_empty()
    );
    let a = ctx_a.organisation_id().as_str();
    let b = ctx_b.organisation_id().as_str();
    let cross = pool
        .execute_simple(
            &format!(
                "BEGIN;
                 SET LOCAL app.org_id = '{a}';
                 SET LOCAL grdr.orgs = '{a}';
                 INSERT INTO token_use_ledger (organisation_id, kind, jti, expires_at_secs)
                 VALUES ('{b}', 'revoked_jti', 'forged', {FAR_FUTURE_SECS});
                 COMMIT;"
            ),
            timeout,
        )
        .unwrap_err();
    assert!(
        cross.message.contains("row-level security"),
        "{}",
        cross.message
    );
    let overwrite = pool
        .execute_simple(
            &format!(
                "BEGIN;
                 SET LOCAL app.org_id = '{a}';
                 SET LOCAL grdr.orgs = '{a}';
                 DELETE FROM token_use_ledger WHERE organisation_id = '{b}';
                 COMMIT;"
            ),
            timeout,
        )
        .unwrap();
    assert!(overwrite.is_empty());
    assert!(
        store
            .is_token_use_active(&ctx_b, TokenUseKind::RevokedJti, "rls-jti", now)
            .unwrap()
    );
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database"]
fn pruning_while_consuming_keeps_live_rows_and_their_schedule() {
    let ctx = org("tok-prune").unwrap();
    let rounds = 40usize;
    // Short rows are judged at a past caller time so the prune below may remove them.
    let past = 1_000_i64;
    thread::scope(|scope| {
        let consumer = scope.spawn(|| {
            let store = replica().unwrap();
            for n in 0..rounds {
                store
                    .consume_token_use(
                        &ctx,
                        TokenUseKind::IdJag,
                        &format!("short-{n}"),
                        past + 1,
                        past,
                    )
                    .unwrap();
                store
                    .consume_token_use(
                        &ctx,
                        TokenUseKind::IdJag,
                        &format!("long-{n}"),
                        FAR_FUTURE_SECS,
                        past,
                    )
                    .unwrap();
            }
        });
        let pruner = scope.spawn(|| {
            let store = replica().unwrap();
            for _ in 0..rounds {
                store.prune_expired_token_uses(past + 10).unwrap();
            }
        });
        consumer.join().unwrap();
        pruner.join().unwrap();
    });

    let store = replica().unwrap();
    for n in 0..rounds {
        assert!(
            store
                .is_token_use_active(&ctx, TokenUseKind::IdJag, &format!("long-{n}"), past)
                .unwrap()
        );
    }
    let pool = PgConnectionPool::new(store.config()).unwrap();
    let org_id = ctx.organisation_id().as_str();
    let scheduled = pool
        .execute_simple(
            &format!("SELECT 1 FROM token_use_schedule WHERE organisation_id = '{org_id}'"),
            store.config().statement_timeout_ms,
        )
        .unwrap();
    assert_eq!(
        scheduled.len(),
        1,
        "live rows must stay scheduled for pruning"
    );
    store.prune_expired_token_uses(past + 10).unwrap();
    assert!(
        !store
            .is_token_use_active(&ctx, TokenUseKind::IdJag, "short-0", past)
            .unwrap()
    );
}
